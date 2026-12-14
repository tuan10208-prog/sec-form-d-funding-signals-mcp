#!/usr/bin/env python3
"""Charge-before-deliver PPE billing v2 for SEC Form D Funding Signals (Standby MCP & Batch)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable, Mapping
from decimal import Decimal
import inspect
import math
import os
import threading
from typing import Any

from .edgar_client import redact_filing_for_charge_limit

FILING_EVENT = "filing_extracted"
BILLABLE_EVENTS = (FILING_EVENT,)
CHARGE_TIMEOUT_SECS = 30.0


class BillingError(RuntimeError):
    """Raised when a PPE charge cannot be confirmed; unpaid filings MUST NOT be delivered."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _supports_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if name == kwarg_name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _parse_valid_charge_count(raw_count: Any) -> int | None:
    if isinstance(raw_count, bool):
        return None
    if isinstance(raw_count, int):
        return max(0, raw_count)
    if isinstance(raw_count, float) and math.isfinite(raw_count):
        return max(0, int(raw_count))
    if isinstance(raw_count, Decimal) and raw_count.is_finite():
        return max(0, int(raw_count))
    return None


def _read_charge_result(charge_res: Any) -> tuple[int, bool]:
    if charge_res is None:
        return 0, False
    if isinstance(charge_res, Mapping):
        raw_count = charge_res.get("charged_count", 0)
        raw_limit = charge_res.get("event_charge_limit_reached", False)
    else:
        raw_count = getattr(charge_res, "charged_count", 0)
        raw_limit = getattr(charge_res, "event_charge_limit_reached", False)
    parsed = _parse_valid_charge_count(raw_count)
    return (parsed if parsed is not None else 0), (raw_limit is True)


class StandbyBilling:
    """Per-server billing state v2 supporting flat PPE prices and Multi-Tenant eventTieredPricingUsd."""

    def __init__(
        self,
        actor_obj: Any,
        loop: asyncio.AbstractEventLoop | None,
        *,
        required: bool,
        configured_events: set[str],
        event_prices: Mapping[str, Decimal],
        max_total_charge_usd: Decimal | None,
        tier_priced_events: Iterable[str] = (),
        timeout: float = CHARGE_TIMEOUT_SECS,
        tenancy_getter: Callable[[], str] | None = None,
    ) -> None:
        self._actor = actor_obj
        self._loop = loop
        self.required = required
        self._tier_priced: set[str] = set()
        if tier_priced_events is not None and not isinstance(tier_priced_events, (str, bytes)):
            try:
                self._tier_priced.update(
                    ev for ev in tier_priced_events if isinstance(ev, str) and ev
                )
            except TypeError:
                pass
        if not self._tier_priced:
            try:
                cm = self._get_charging_manager()
            except Exception:  # noqa: BLE001
                cm = None
            raw_tier = getattr(cm, "_tier_priced_events", None) or set()
            if not isinstance(raw_tier, (str, bytes)):
                try:
                    self._tier_priced.update(
                        ev for ev in raw_tier if isinstance(ev, str) and ev
                    )
                except TypeError:
                    pass
        self._configured = set(configured_events) | self._tier_priced
        self._prices = dict(event_prices)
        self._max_total = max_total_charge_usd
        self._timeout = timeout
        self._tenancy_getter = tenancy_getter
        self._spent = Decimal(0)
        self._reserved = Decimal(0)
        self._lock = threading.Lock()

    def _get_charging_manager(self) -> Any:
        get_cm = getattr(self._actor, "get_charging_manager", None)
        if not callable(get_cm):
            return None
        return get_cm()

    def _resolve_is_multi_tenant(self, cm: Any) -> bool:
        cm_flag = getattr(cm, "is_multi_tenant", None) if cm is not None else None
        if isinstance(cm_flag, bool):
            return cm_flag
        if self._tenancy_getter is not None:
            try:
                tenancy = str(self._tenancy_getter() or "").strip().upper()
            except Exception:  # noqa: BLE001
                tenancy = "UNKNOWN"
            if tenancy == "MULTI_TENANT":
                return True
            if tenancy == "SINGLE_TENANT":
                return False
        env_origin = (os.environ.get("APIFY_META_ORIGIN") or "").strip().upper()
        charge_fn = getattr(self._actor, "charge", None)
        if (
            env_origin == "STANDBY"
            and self._max_total is None
            and callable(charge_fn)
            and _supports_kwarg(charge_fn, "request_id")
        ):
            return True
        return False

    @property
    def is_multi_tenant(self) -> bool:
        try:
            cm = self._get_charging_manager()
        except Exception:  # noqa: BLE001
            cm = None
        return self._resolve_is_multi_tenant(cm)

    def is_event_billable(self, event_name: str) -> bool:
        if str(event_name or "").startswith("apify-"):
            return False
        return self.required and ((not self._configured) or event_name in self._configured)

    def is_ready(self) -> bool:
        """True iff PPE charging is configured and Standby billable events have valid flat or MT tier pricing."""
        return self.required and all(
            (ev in self._prices and self._prices[ev].is_finite() and self._prices[ev] >= 0)
            or (self.is_multi_tenant and ev in self._tier_priced)
            for ev in BILLABLE_EVENTS
        )

    def session(self, request_id: str) -> "BillingSession":
        return BillingSession(self, request_id)

    def _affordable_locked(self, cm: Any, event_name: str, wanted: int) -> int:
        limit: int | None = None
        price = self._prices.get(event_name)
        if cm is not None:
            reached = getattr(cm, "is_event_charge_limit_reached", None)
            if callable(reached) and reached(event_name) is True:
                return 0
            get_cm_max = getattr(cm, "get_max_total_charge_usd", None)
            get_cm_spent = getattr(cm, "calculate_total_charged_amount", None)
            if callable(get_cm_max) and callable(get_cm_spent) and price is not None and price > 0:
                cm_max = get_cm_max()
                cm_spent = get_cm_spent()
                if isinstance(cm_max, Decimal) and cm_max.is_finite() and isinstance(cm_spent, Decimal):
                    rem_cm = max(Decimal(0), cm_max - cm_spent - self._reserved)
                    cm_local = int(rem_cm // price)
                    limit = cm_local if limit is None else min(limit, cm_local)
            else:
                max_fn = getattr(cm, "calculate_max_event_charge_count_within_limit", None)
                if callable(max_fn):
                    cm_limit = max_fn(event_name)
                    if isinstance(cm_limit, int) and not isinstance(cm_limit, bool):
                        if price is not None and price > 0 and self._reserved > 0:
                            rem_usd = max(Decimal(0), Decimal(cm_limit) * price - self._reserved)
                            cm_limit = int(rem_usd // price)
                        limit = max(0, cm_limit) if limit is None else min(limit, max(0, cm_limit))
        if self._max_total is not None and price is not None and price > 0:
            local = int(max(Decimal(0), self._max_total - self._spent - self._reserved) // price)
            limit = local if limit is None else min(limit, local)
        return wanted if limit is None else max(0, min(wanted, limit))

    def charge(
        self,
        event_name: str,
        count: int,
        request_id: str,
        *,
        idempotency_key: str | None = None,
    ) -> int:
        if str(event_name or "").startswith("apify-"):
            raise BillingError("forbidden_event", f"Synthetic event '{event_name}' must never be manually charged")
        if count <= 0:
            return 0
        if self._loop is None or not hasattr(self._actor, "charge"):
            raise BillingError("billing_unavailable", "billing is required but no Actor charging channel is available")

        clean_req_id = str(request_id or "").strip()
        reserved_usd = Decimal(0)
        price = self._prices.get(event_name)

        with self._lock:
            try:
                cm = self._get_charging_manager()
            except BillingError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise BillingError("billing_failed", f"get_charging_manager() failed: {type(exc).__name__}: {exc}") from exc

            is_mt = self._resolve_is_multi_tenant(cm)
            if is_mt:
                if not clean_req_id:
                    raise BillingError(
                        "missing_request_id",
                        "Multi-tenant billing requires a non-empty X-Actor-Request-ID header",
                    )
                if not _supports_kwarg(self._actor.charge, "request_id"):
                    raise BillingError(
                        "billing_unavailable",
                        "Multi-tenant Actor.charge must accept request_id",
                    )
                allowed = count
            else:
                try:
                    allowed = self._affordable_locked(cm, event_name, count)
                except BillingError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    raise BillingError("billing_failed", f"budget check failed: {type(exc).__name__}: {exc}") from exc
                if allowed <= 0:
                    return 0
                if price is not None and price > 0:
                    reserved_usd = price * allowed
                    self._reserved += reserved_usd

        charge_kwargs: dict[str, Any] = {"count": allowed}
        if clean_req_id and _supports_kwarg(self._actor.charge, "request_id"):
            charge_kwargs["request_id"] = clean_req_id
        clean_idem = str(idempotency_key).strip() if idempotency_key is not None else ""
        if clean_idem and _supports_kwarg(self._actor.charge, "idempotency_key"):
            charge_kwargs["idempotency_key"] = clean_idem

        res: Any = None
        call_exc: BaseException | None = None
        try:
            fut = asyncio.run_coroutine_threadsafe(
                self._actor.charge(event_name, **charge_kwargs),
                self._loop,
            )
            try:
                res = fut.result(timeout=self._timeout)
            except BaseException:
                fut.cancel()
                raise
        except BaseException as exc:
            call_exc = exc

        if call_exc is not None:
            if reserved_usd > 0:
                with self._lock:
                    self._reserved = max(Decimal(0), self._reserved - reserved_usd)
            if isinstance(call_exc, BillingError):
                raise call_exc
            if isinstance(call_exc, Exception):
                raise BillingError(
                    "billing_failed",
                    f"charge({event_name}) failed: {type(call_exc).__name__}: {call_exc}",
                ) from call_exc
            raise call_exc

        if is_mt:
            mt_raw_count = (
                res.get("charged_count")
                if isinstance(res, Mapping)
                else getattr(res, "charged_count", None)
            )
            if res is None or _parse_valid_charge_count(mt_raw_count) is None:
                raise BillingError(
                    "billing_failed",
                    f"charge({event_name}) returned unreadable result in multi-tenant mode",
                )

        charged, _limit = _read_charge_result(res)
        charged = min(charged, allowed)

        with self._lock:
            if not is_mt:
                if reserved_usd > 0:
                    self._reserved = max(Decimal(0), self._reserved - reserved_usd)
                if price is not None and price > 0 and charged > 0:
                    self._spent += price * charged

        return charged


class BillingSession:
    """Billing handle for ONE Standby tools/call (one X-Actor-Request-ID)."""

    def __init__(self, billing: StandbyBilling, request_id: str) -> None:
        self._billing = billing
        self.request_id = str(request_id or "").strip()
        self.budget_exhausted = False
        self._seq = 0
        self._seq_lock = threading.Lock()

    def is_billable(self) -> bool:
        return self._billing.is_event_billable(FILING_EVENT)

    def _next_idempotency_key(self, event_name: str) -> str | None:
        with self._seq_lock:
            self._seq += 1
            seq = self._seq
        if not self.request_id:
            return None
        return f"{self.request_id}:{event_name}:{seq}"

    def charge_filings(self, count: int) -> int:
        if count <= 0:
            return 0
        if not self._billing.is_event_billable(FILING_EVENT):
            return count
        if self.budget_exhausted:
            return 0
        idem_key = self._next_idempotency_key(FILING_EVENT)
        charged = self._billing.charge(FILING_EVENT, count, self.request_id, idempotency_key=idem_key)
        if charged < count:
            self.budget_exhausted = True
        return charged


def settle_filing_results(
    filings: list[dict[str, Any]],
    billing: BillingSession | None,
) -> tuple[list[dict[str, Any]], bool]:
    """Charge-Before-Deliver settlement for extracted Form D filings. Zero matches = $0.00."""
    settled = [dict(rec) for rec in filings]
    billable_indices = [idx for idx, rec in enumerate(settled) if rec.get("status") == "extracted"]
    m_billable = len(billable_indices)
    if m_billable == 0 or billing is None or not billing.is_billable():
        for rec in settled:
            rec["charged"] = False
            rec["charge_limit_reached"] = False
        return settled, False

    charged_count = max(0, min(m_billable, int(billing.charge_filings(m_billable))))
    limit_reached = charged_count < m_billable

    for idx, rec in enumerate(settled):
        if rec.get("status") != "extracted":
            rec["charged"] = False
            rec["charge_limit_reached"] = False

    for rank, idx in enumerate(billable_indices):
        if rank < charged_count:
            settled[idx]["charged"] = True
            settled[idx]["charge_limit_reached"] = False
        else:
            settled[idx] = redact_filing_for_charge_limit(settled[idx])

    return settled, limit_reached
