# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The install script's transaction identifiers, against a stubbed HTTP layer."""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from admin_transactions import HEADER, AdminTransactions  # noqa: E402

BASE = "https://sts.example/realm/acme"
INDEX = {
    "operations": [
        {"method": "GET", "path": "/admin-api", "operationId": "getIndex", "transaction": None},
        {"method": "POST", "path": "/admin-api/roles/add-member", "operationId": "addRoleMember",
         "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/users/set-password", "operationId": "setUserPassword",
         "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/applications/add", "operationId": "addApplicationAttribute",
         "transaction": None},
        {"method": "POST", "path": "/admin-api/transactions/probe-navigation",
         "operationId": "postAdminTransactionsProbeNavigation", "transaction": {"type": "navigation"}},
    ],
}


class Stub:
    """A stand-in for the script's HTTP layer: records each request, answers from a table."""

    def __init__(self, index=None, create_status=200, raise_on_index=False):
        self.requests = []
        self.index = INDEX if index is None else index
        self.create_status = create_status
        self.raise_on_index = raise_on_index
        self.issued = 0

    def __call__(self, url, method, headers, body):
        self.requests.append({"url": url, "method": method, "headers": dict(headers), "body": body})
        if url == f"{BASE}/admin-api" and method == "GET":
            if self.raise_on_index:
                raise SystemExit("GET answered 502 with non-JSON")
            return {"status": 200, "body": self.index}
        if url == f"{BASE}/admin-api/transactions" and method == "POST":
            if self.create_status != 200:
                return {"status": self.create_status, "body": {"error": "transaction_forbidden"}}
            self.issued += 1
            return {"status": 200, "body": {"ok": True, "transactionId": f"tx-{self.issued}",
                                            "statusHandle": f"handle-{self.issued}", "type": "api"}}
        raise AssertionError(f"unexpected {method} {url}")

    def creates(self):
        return [r for r in self.requests if r["url"].endswith("/admin-api/transactions")]


class TransactionIdentifiers(unittest.TestCase):
    def test_a_marked_call_carries_the_header_and_an_unmarked_one_does_not(self):
        stub = Stub()
        tx = AdminTransactions(BASE, stub)
        self.assertEqual(tx.headers("POST", f"{BASE}/admin-api/roles/add-member", "token-a"), {HEADER: "tx-1"})
        self.assertEqual(tx.headers("POST", "/admin-api/applications/add", "token-a"), {})
        self.assertEqual(tx.headers("POST", "/admin-api/applications/create", "token-a"), {})
        self.assertEqual(tx.headers("GET", "/admin-api/users?user=tu", "token-a"), {})
        # a navigation-type mark is a browser's, never a program's
        self.assertEqual(tx.headers("POST", "/admin-api/transactions/probe-navigation", "token-a"), {})
        creates = stub.creates()
        self.assertEqual(len(creates), 1)
        self.assertEqual(json.loads(creates[0]["body"]), {"operation": "addRoleMember", "type": "api"})

    def test_the_identifier_is_created_with_the_token_that_makes_the_call(self):
        stub = Stub()
        tx = AdminTransactions(BASE, stub)
        tx.headers("POST", "/admin-api/users/set-password", "token-b")
        self.assertEqual(stub.creates()[0]["headers"]["authorization"], "Bearer token-b")

    def test_each_call_gets_a_fresh_identifier_and_the_index_is_read_once(self):
        stub = Stub()
        tx = AdminTransactions(BASE, stub)
        first = tx.headers("POST", "/admin-api/roles/add-member", "token-a")
        second = tx.headers("POST", "/admin-api/roles/add-member", "token-a")
        third = tx.headers("POST", "/admin-api/users/set-password", "token-a")
        self.assertEqual([first[HEADER], second[HEADER], third[HEADER]], ["tx-1", "tx-2", "tx-3"])
        self.assertEqual(len([r for r in stub.requests if r["method"] == "GET"]), 1)

    def test_a_refused_create_falls_back_to_a_call_without_the_header(self):
        stub = Stub(create_status=403)
        tx = AdminTransactions(BASE, stub)
        self.assertEqual(tx.headers("POST", "/admin-api/roles/add-member", "token-a"), {})
        self.assertEqual(len(stub.creates()), 1)

    def test_an_unavailable_index_falls_back_to_calls_without_the_header(self):
        for stub in (Stub(raise_on_index=True), Stub(index={"error": "nope"})):
            tx = AdminTransactions(BASE, stub)
            self.assertEqual(tx.headers("POST", "/admin-api/roles/add-member", "token-a"), {})
            self.assertEqual(stub.creates(), [])

    def test_a_transaction_required_refusal_says_what_to_do(self):
        refused = {"status": 400, "body": {"error": "transaction_required"}}
        message = AdminTransactions.refusal("POST", f"{BASE}/admin-api/roles/add-member", refused)
        self.assertIn("POST /admin-api/roles/add-member", message)
        self.assertIn("rcbj/iya-sts#2761", message)
        self.assertIn('{"key":"transactions.enforce","value":"warn"}', message)
        self.assertIsNone(AdminTransactions.refusal("POST", "/admin-api/roles/add-member",
                                                    {"status": 200, "body": {"ok": True}}))
        self.assertIsNone(AdminTransactions.refusal("POST", "/admin-api/roles/add-member",
                                                    {"status": 400, "body": {"errors": ["already"]}}))


if __name__ == "__main__":
    unittest.main()
