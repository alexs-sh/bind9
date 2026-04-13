"""
Copyright (C) Internet Systems Consortium, Inc. ("ISC")

SPDX-License-Identifier: MPL-2.0

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0.  If a copy of the MPL was not distributed with this
file, you can obtain one at https://mozilla.org/MPL/2.0/.

See the COPYRIGHT file distributed with this work for additional
information regarding copyright ownership.
"""

import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from isctest.asyncserver import (
    QnameHandler,
    QnameQtypeHandler,
    ResponseHandler,
    StaticResponseHandler,
)

# Pylint on Python<=3.13 and below throws false positives about the class factory functions.
# pylint: disable=abstract-class-instantiated


def rrset(
    owner: str,
    ttl: int,
    rdtype: dns.rdatatype.RdataType,
    rdata: str,
) -> dns.rrset.RRset:
    return dns.rrset.from_text(owner, ttl, dns.rdataclass.IN, rdtype, rdata)


def soa(owner: str, ttl: int = 300) -> dns.rrset.RRset:
    return rrset(owner, ttl, dns.rdatatype.SOA, ". . 0 0 0 0 300")


def ns(owner: str, target: str, ttl: int = 300) -> dns.rrset.RRset:
    return rrset(owner, ttl, dns.rdatatype.NS, target)


def a(owner: str, address: str, ttl: int = 300) -> dns.rrset.RRset:
    return rrset(owner, ttl, dns.rdatatype.A, address)


def txt(owner: str, data: str, ttl: int = 2) -> dns.rrset.RRset:
    return rrset(owner, ttl, dns.rdatatype.TXT, f'"{data}"')


def cname(owner: str, target: str, ttl: int) -> dns.rrset.RRset:
    return rrset(owner, ttl, dns.rdatatype.CNAME, target)


def a_handler(
    name_prefix: str,
    owner: str,
    ttl: int = 300,
    delay: float = 0.0,
    address: str = "10.53.0.2",
) -> ResponseHandler:
    return type(
        f"{name_prefix}AHandler",
        (QnameQtypeHandler, StaticResponseHandler),
        {
            "qnames": [owner],
            "qtypes": [dns.rdatatype.A],
            "answer": [a(owner, ttl=ttl, address=address)],
            "delay": delay,
        },
    )()


def ns_handler(
    name_prefix: str,
    owner: str,
    target: str,
    ttl: int = 300,
    glue_ttl: int = 300,
    address: str = "10.53.0.2",
    in_answer: bool = False,
) -> ResponseHandler:
    rrset_section = "answer" if in_answer else "authority"
    return type(
        f"{name_prefix}NsHandler",
        (QnameQtypeHandler, StaticResponseHandler),
        {
            "qnames": [owner],
            "qtypes": [dns.rdatatype.NS],
            rrset_section: [ns(owner, target, ttl=ttl)],
            "additional": [a(target, address=address, ttl=glue_ttl)],
        },
    )()


def soa_handler(name_prefix: str, owner: str, ttl: int = 300) -> ResponseHandler:
    return type(
        f"{name_prefix}SoaHandler",
        (QnameQtypeHandler, StaticResponseHandler),
        {
            "qnames": [owner],
            "qtypes": [dns.rdatatype.SOA],
            "answer": [soa(owner, ttl=ttl)],
        },
    )()


def other_types_handler(
    name_prefix: str,
    qname_or_qnames: str | list[str],
    zone: str,
    ttl: int = 300,
    delay: float = 0.0,
) -> ResponseHandler:
    qnames = [qname_or_qnames] if isinstance(qname_or_qnames, str) else qname_or_qnames
    return type(
        f"{name_prefix}OtherTypesHandler",
        (QnameHandler, StaticResponseHandler),
        {
            "authority": [soa(zone, ttl=ttl)],
            "qnames": qnames,
            "delay": delay,
        },
    )()


def cname_handler(
    name_prefix: str, owner: str, target: str, ttl: int = 300
) -> ResponseHandler:
    return type(
        f"{name_prefix}CnameHandler",
        (QnameHandler, StaticResponseHandler),
        {
            "qnames": [owner],
            "answer": [cname(owner, target, ttl=ttl)],
        },
    )()


def cname_a_handler(
    name_prefix: str, owner: str, target: str, ttl: int = 300
) -> ResponseHandler:
    return type(
        f"{name_prefix}CnameAHandler",
        (QnameQtypeHandler, StaticResponseHandler),
        {
            "qnames": [owner],
            "qtypes": [dns.rdatatype.A],
            "answer": [cname(owner, target, ttl=ttl)],
        },
    )()


def txt_handler(
    name_prefix: str, owner: str, text: str, ttl: int = 300
) -> ResponseHandler:
    return type(
        f"{name_prefix}TxtHandler",
        (QnameQtypeHandler, StaticResponseHandler),
        {
            "qnames": [owner],
            "qtypes": [dns.rdatatype.TXT],
            "answer": [txt(owner, text, ttl=ttl)],
        },
    )()


def fallback_handler(zone: str, ttl: int = 300) -> ResponseHandler:
    return type(
        "FallbackHandler",
        (StaticResponseHandler,),
        {
            "rcode": dns.rcode.NXDOMAIN,
            "authority": [soa(zone, ttl=ttl)],
        },
    )()
