"""Compact MCP interface to the shared Memty ledger.

Trust model for MCP clients:
- **Reads (direct):** ``memty_sync(action="recall")`` and ``memty://capsule/{namespace}``
  return privacy-filtered capsules (CONFIDENTIAL values redacted; SECRET slots refused).
  ``memty_drill`` reads archived source only when ``MEMTY_PROVIDER`` is a local model.
- **Writes by default (review-first):** ``memty_propose``, ``memty_sync(action="remember")``,
  and ``memty_sync(set_slots=...)`` save brand-new slots as ``EXTRACTED`` (never
  ``USER_CONFIRMED``) and queue changes to existing or deleted slots in ``memty inbox``.
  ``memty_sync(action="forget")`` queues a deletion in ``memty inbox`` instead of erasing
  the fact, its history, or its archived source.
- **Direct writes opt-in:** set ``MEMTY_MCP_DIRECT_WRITES=1`` (or connect with
  ``memty connect --direct-writes``) only if you trust every connected MCP client and any
  content it reads; prompt-injected tool calls can otherwise overwrite confirmed facts
  or purge memory without approval.
"""
from __future__ import annotations

import os

from ...context.privacy import LocalRoutingRequired
from ...vault.paths import default_user_id, default_vault_path
from ...vault.ledger import (LOCAL_PROVIDERS, LockedSlot, MemtyLedger, TombstonedSlot,
                             _SENSITIVITY_RANK, _client_name)
from ...trust.receipts import log_blocked, log_served

try:  # module level so FastMCP can resolve the ``ctx: Context`` annotation
    from mcp.server.fastmcp import Context
except ImportError:  # pragma: no cover - create_server reports the missing dependency
    Context = None  # type: ignore[assignment,misc]

MAX_SYNC_SLOTS = 25
MAX_DRILL_CHARS = 4000
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def direct_writes_enabled(direct_writes: bool | None = None) -> bool:
    """True when the user explicitly opted into direct MCP overwrites and purges."""
    if direct_writes is not None:
        return bool(direct_writes)
    return os.getenv("MEMTY_MCP_DIRECT_WRITES", "").strip().casefold() in _TRUTHY


def create_server(ledger: MemtyLedger, *, direct_writes: bool | None = None):
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as error:
        raise RuntimeError("MCP support requires: pip install memty") from error
    allow_direct = direct_writes_enabled(direct_writes)
    write_instructions = (
        "Direct MCP writes are enabled (MEMTY_MCP_DIRECT_WRITES=1): memty_sync remember/set_slots "
        "write directly and forget purges; confirm destructive changes with the user first. "
        if allow_direct else
        "New facts written via memty_sync or memty_propose are saved as extracted (not user-confirmed); "
        "changes to existing or deleted slots and forget requests wait in the user's inbox for approval. "
    )
    server = FastMCP("Memty", instructions=(
        "Call memty_sync with a namespace to recall memory; resources are not loaded automatically. "
        "Save or forget only on explicit user request. "
        + write_instructions
        + "Call memty_drill only when the user explicitly requests the archived source. Never claim a "
        "change succeeded unless the tool result reports it was applied."
    ))
    # MCP clients may forward results to a remote model; do not treat them as local.
    # Privacy decisions use this configured provider, never the client's self-reported name.
    provider = os.getenv("MEMTY_PROVIDER", "mcp")

    def client_name(ctx: Context | None) -> str | None:
        try:
            info = ctx.session.client_params.clientInfo  # type: ignore[union-attr]
            return str(info.name) or None
        except Exception:  # no ctx, outside a request, or a client that sent no clientInfo
            return None

    def kept_sensitivity(namespace: str, slot: str, requested: str) -> str:
        """An agent's write never lowers a slot's sensitivity (only the user's terminal can)."""
        requested = str(requested or "PUBLIC").upper()
        try:
            current = ledger.find(namespace, slot)
        except ValueError:
            return requested  # invalid names: record() reports the error
        if current and not current["tombstone"] and (
                _SENSITIVITY_RANK.get(current["sensitivity"], 0) > _SENSITIVITY_RANK.get(requested, 0)):
            return current["sensitivity"]
        return requested

    def capsule(namespace: str, query: str = "", client: str | None = None) -> dict:
        try:
            result = ledger.context(query, provider=provider, namespace=namespace,
                                    token_budget=120, strict_namespace=True)
        except LocalRoutingRequired as error:
            log_blocked(ledger, "mcp", provider, namespace=namespace, client=client)
            return {"error": "local_routing_required", **error.as_dict()}
        if result["text"]:
            log_served(ledger, "mcp", provider, result, namespace=namespace, client=client)
        return {"text": result["text"], "approx_tokens": result["approx_tokens"]}

    @server.resource("memty://capsule/{namespace}")
    def memty_capsule(namespace: str) -> str:
        """Read the provider-filtered, 120-token namespace capsule."""
        import json
        return json.dumps(capsule(namespace), ensure_ascii=False)

    @server.tool()
    def memty_sync(namespace: str, action: str = "recall", query: str = "",
                   slot: str = "", value: str = "", sensitivity: str = "PUBLIC",
                   set_slots: dict[str, str] | None = None, ctx: Context | None = None) -> dict:
        """Recall a capsule; on explicit request propose or save slots and return the updated capsule."""
        client = client_name(ctx)
        actor = client or provider
        if set_slots is not None:
            if action != "recall" or slot or value:
                raise ValueError("set_slots cannot be combined with action, slot, or value")
            if (not isinstance(set_slots, dict) or not 1 <= len(set_slots) <= MAX_SYNC_SLOTS
                    or not all(isinstance(k, str) and isinstance(v, str) for k, v in set_slots.items())):
                raise ValueError("set_slots must contain 1 to 25 string slot/value pairs")
            saved, pending_review, unchanged, skipped = [], [], [], []
            for key, item in set_slots.items():
                try:
                    kept = kept_sensitivity(namespace, key, sensitivity)
                    if allow_direct:
                        record = ledger.record(
                            namespace, key, item, verification_state="USER_CONFIRMED",
                            sensitivity=kept, source_id="agent:" + _client_name(actor, "agent"))
                        saved.append(record["slot"])
                    else:
                        outcome = ledger.propose(namespace, key, item, sensitivity=kept,
                                                 proposed_by=actor)
                        if outcome["status"] == "applied":
                            saved.append(outcome["slot"])
                        elif outcome["status"] == "pending_review":
                            pending_review.append({
                                "slot": outcome["slot"],
                                "proposal_id": outcome["proposal_id"],
                                "status": "pending_review",
                            })
                        else:
                            unchanged.append(outcome["slot"])
                except (LockedSlot, TombstonedSlot, ValueError) as error:
                    skipped.append({"slot": key, "reason": type(error).__name__})
            reply = {**capsule(namespace, query, client), "saved": saved, "skipped": skipped}
            if not allow_direct:
                reply["pending_review"] = pending_review
                reply["unchanged"] = unchanged
                if pending_review:
                    reply["message"] = (
                        "New slots were saved as extracted; changes to existing or deleted slots "
                        "were queued for user review (memty approve)."
                    )
            return reply
        if action == "recall":
            return capsule(namespace, query, client)
        if action == "remember":
            kept = kept_sensitivity(namespace, slot, sensitivity)
            if allow_direct:
                record = ledger.record(
                    namespace, slot, value, verification_state="USER_CONFIRMED",
                    sensitivity=kept, source_id="agent:" + _client_name(actor, "agent"))
                return {"status": "saved", "namespace": record["namespace"], "slot": record["slot"],
                        "verification_state": record["verification_state"]}
            result = ledger.propose(namespace, slot, value, sensitivity=kept, proposed_by=actor)
            if result["status"] == "applied":
                result["message"] = "Saved as extracted (not user-confirmed)."
            elif result["status"] == "pending_review":
                result["message"] = ("Queued for the user's review; the saved value is unchanged "
                                     "until they run memty approve.")
            return result
        if action == "forget":
            if allow_direct:
                result = ledger.forget(namespace, slot, purge_raw=True)
                return {"status": "forgotten" if result else "not_found", "namespace": namespace, "slot": slot}
            result = ledger.propose_forget(namespace, slot, proposed_by=actor)
            if result["status"] == "pending_review":
                result["message"] = ("Deletion queued for the user's review; the fact and its history "
                                     "are unchanged until they run memty approve.")
            return result
        raise ValueError("action must be recall, remember, or forget")

    @server.tool()
    def memty_propose(namespace: str, slot: str, value: str, reason: str = "",
                      sensitivity: str = "PUBLIC", ctx: Context | None = None) -> dict:
        """Propose a fact you learned. New slots are saved as extracted; a change to an
        existing or user-deleted slot is queued for the user's approval (memty inbox)."""
        result = ledger.propose(namespace, slot, value, sensitivity=sensitivity, reason=reason,
                                proposed_by=client_name(ctx) or provider)
        if result["status"] == "pending_review":
            result["message"] = ("Queued for the user's review; the saved value is unchanged "
                                 "until they run memty approve.")
        return result

    @server.tool()
    def memty_drill(namespace: str, slot: str) -> dict:
        """Read archived source for one slot, only for an explicitly requested local model."""
        if provider.casefold() not in LOCAL_PROVIDERS:
            return {"error": "local_only", "message": "Archived source is available only to a local model."}
        fact = ledger.find(namespace, slot)
        if not fact or fact["tombstone"]:
            return {"error": "not_found"}
        raw = ledger.drill_down(fact_id=fact["id"])
        if raw is None:
            return {"error": "no_archived_source"}
        content = raw["raw_content"]
        return {"namespace": namespace, "slot": slot,
                "source": content[:MAX_DRILL_CHARS], "truncated": len(content) > MAX_DRILL_CHARS}

    return server


def main() -> None:
    from ...runtime.daemon import DaemonLedger
    ledger = DaemonLedger(default_vault_path(), default_user_id())
    try:
        create_server(ledger).run(transport="stdio")
    finally:
        ledger.close()


if __name__ == "__main__":
    main()
