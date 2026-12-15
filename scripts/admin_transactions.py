# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Transaction identifiers for iya-sts's management API: the Iya-Transaction-ID header.

iya-sts marks some /admin-api operations (roles/add-member and users/set-password among the ones
the install script calls) with `transaction: {"type": "api"}` in the index it answers at
GET <base>/admin-api. When the realm's `transactions.enforce` is `on`, which it is in product
mode, a call to a marked operation without an identifier is refused with 400
{"error": "transaction_required"}.

So, before each call to a marked operation, this creates an identifier with
POST <base>/admin-api/transactions {"operation": "<operationId>", "type": "api"} using THE SAME
access token as the call (a program's identifier is bound to that token), and the call carries
the answer's transactionId as Iya-Transaction-ID. An identifier is good for one call, so every
call gets a fresh one.

An iya-sts that answers no index, or refuses the create (an older one answers 403
transaction_forbidden to a client-credentials token), is not an error here: the call goes out
without the header and runs wherever `transactions.enforce` is `warn` or `off`. If it is then
refused with transaction_required, refusal() says what to do about it.

The identifier and the status handle are secrets: nothing here prints or logs either one.
"""

from __future__ import annotations

import json
import urllib.parse

HEADER = "Iya-Transaction-ID"


def _path_of(url_or_path: str) -> str:
    """The path from /admin-api on, without a query: what the index's rows name."""
    path = urllib.parse.urlsplit(url_or_path).path
    at = path.find("/admin-api")
    return path[at:] if at >= 0 else path


class AdminTransactions:
    """Creates an identifier for each call to an operation the management API marks.

    send(url, method, headers, body) makes one request and answers {"status": int, "body": dict};
    it is the script's own HTTP layer, so tests stub it. body is a JSON string or None.
    """

    def __init__(self, base: str, send):
        self.base = base.rstrip("/")
        self.send = send
        self.marked: dict[tuple[str, str], str] | None = None

    def load(self, token: str) -> None:
        """Read the index once. An index that cannot be read marks nothing."""
        if self.marked is not None:
            return
        self.marked = {}
        try:
            reply = self.send(f"{self.base}/admin-api", "GET",
                              {"accept": "application/json", "authorization": f"Bearer {token}"}, None)
        except (Exception, SystemExit):  # an unreadable index means the calls go out bare
            return
        body = reply.get("body") if isinstance(reply, dict) else None
        if not isinstance(reply, dict) or reply.get("status") != 200 or not isinstance(body, dict):
            return
        for row in body.get("operations") or []:
            if not isinstance(row, dict):
                continue
            marked = row.get("transaction")
            if isinstance(marked, dict) and marked.get("type") == "api" and isinstance(row.get("operationId"), str):
                self.marked[(str(row.get("method", "")).upper(), _path_of(str(row.get("path", ""))))] = row["operationId"]

    def operation(self, method: str, url_or_path: str) -> str | None:
        """The operationId of a marked operation, or None when the call needs no identifier."""
        return (self.marked or {}).get((method.upper(), _path_of(url_or_path)))

    def headers(self, method: str, url_or_path: str, token: str) -> dict:
        """The header a call needs: a fresh Iya-Transaction-ID for a marked operation, else nothing."""
        self.load(token)
        operation = self.operation(method, url_or_path)
        if operation is None:
            return {}
        try:
            reply = self.send(f"{self.base}/admin-api/transactions", "POST", {
                "accept": "application/json", "content-type": "application/json",
                "authorization": f"Bearer {token}",
            }, json.dumps({"operation": operation, "type": "api"}))
        except (Exception, SystemExit):  # no identifier: the call goes out bare, see refusal()
            return {}
        body = reply.get("body") if isinstance(reply, dict) else None
        if not isinstance(body, dict) or reply.get("status") not in (200, 201):
            return {}
        identifier = body.get("transactionId")
        if not isinstance(identifier, str) or not identifier:
            return {}
        return {HEADER: identifier}

    @staticmethod
    def refusal(method: str, url_or_path: str, reply: dict) -> str | None:
        """What to tell the operator when a call was refused for want of an identifier, else None."""
        body = reply.get("body") if isinstance(reply, dict) else None
        if not isinstance(body, dict) or body.get("error") != "transaction_required":
            return None
        return (f"{method.upper()} {_path_of(url_or_path)} was refused with transaction_required: this iya-sts "
                "enforces transaction identifiers (transactions.enforce is on) and did not create one for this "
                "script's client-credentials token. Either run an iya-sts that includes rcbj/iya-sts#2761, or "
                "set the realm's transactions.enforce to warn: POST /admin-api/config/set "
                '{"key":"transactions.enforce","value":"warn"}')
