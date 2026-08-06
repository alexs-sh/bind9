# Copyright (C) Internet Systems Consortium, Inc. ("ISC")
#
# SPDX-License-Identifier: MPL-2.0
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0.  If a copy of the MPL was not distributed with this
# file, you can obtain one at https://mozilla.org/MPL/2.0/.
#
# See the COPYRIGHT file distributed with this work for additional
# information regarding copyright ownership.

import dns.message

from isctest.instance import NamedInstance

import isctest

from .ncache_ans import TRIGGER


def query(ns3: NamedInstance, qname: str) -> dns.message.Message:
    return isctest.query.tcp(dns.message.make_query(qname, "A"), ns3.ip)


def test_oversized_negative_cache_entry(ns3: NamedInstance) -> None:
    """
    A negative cache record that does not fit in a dns_rdata_t must be
    rejected rather than stored with a truncated length, which used to make
    every subsequent reader of the cache entry fail an assertion.
    """
    isctest.check.noerror(query(ns3, "before.example."))

    # The response cannot be cached, so the query has to fail.
    isctest.check.servfail(query(ns3, TRIGGER))

    # The resolver has to be alive and still resolving afterwards.
    isctest.check.noerror(query(ns3, "after.example."))
