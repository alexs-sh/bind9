"""
Copyright (C) Internet Systems Consortium, Inc. ("ISC")

SPDX-License-Identifier: MPL-2.0

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0.  If a copy of the MPL was not distributed with this
file, you can obtain one at https://mozilla.org/MPL/2.0/.

See the COPYRIGHT file distributed with this work for additional
information regarding copyright ownership.
"""

from collections.abc import AsyncGenerator

import struct

import dns.flags
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from isctest.asyncserver import (
    AsyncDnsServer,
    BytesResponseSend,
    DnsProtocol,
    QueryContext,
    ResponseAction,
    ResponseHandler,
)

from ..ncache_ans import OWNER_OFFSET, SOA_COUNT, TRIGGER, TRIGGER_WIRE


class OversizedNegativeCacheEntryHandler(ResponseHandler):
    """
    Answer the trigger query with an NXDOMAIN whose authority section holds
    enough SOA records to make the resolver's negative cache record for it
    exactly 65536 bytes long.

    The response has to be assembled by hand: the records must be
    byte-identical, because dns_message_parse() rejects a singleton type whose
    duplicates differ, and dnspython would collapse them into a single RR.
    """

    def match(self, qctx: QueryContext) -> bool:
        return qctx.qname == dns.name.from_text(TRIGGER) and (
            qctx.qtype == dns.rdatatype.A
        )

    async def get_responses(
        self, qctx: QueryContext
    ) -> AsyncGenerator[ResponseAction, None]:
        if qctx.protocol == DnsProtocol.UDP:
            # The crafted response is around 4.7 kB, so make the resolver ask
            # again over TCP rather than relying on a large datagram arriving.
            truncated = qctx.query
            truncated.flags |= dns.flags.QR | dns.flags.AA | dns.flags.TC
            yield BytesResponseSend(truncated.to_wire())
            return

        yield BytesResponseSend(self._craft_response(qctx))

    @staticmethod
    def _craft_response(qctx: QueryContext) -> bytes:
        # MNAME and RNAME both point at the QNAME in the question section, so
        # each SOA expands from 24 wire bytes to 530 stored bytes.
        rdata = b"\xc0\x0c" * 2 + struct.pack("!IIIII", 1, 3600, 600, 86400, 300)
        soa = (
            struct.pack("!H", 0xC000 | OWNER_OFFSET)
            + struct.pack(
                "!HHIH", dns.rdatatype.SOA, dns.rdataclass.IN, 3600, len(rdata)
            )
            + rdata
        )

        header = struct.pack(
            "!HHHHHH",
            qctx.query.id,
            dns.flags.QR | dns.flags.AA | dns.rcode.NXDOMAIN,
            1,
            0,
            SOA_COUNT,
            0,
        )

        # Echo the QNAME back exactly as it was received; the compression
        # pointers above are offsets into it.
        qname = qctx.query.question[0].name.to_wire()
        assert len(qname) == len(TRIGGER_WIRE)
        question = qname + struct.pack("!HH", qctx.qtype, qctx.qclass)

        return header + question + soa * SOA_COUNT


def main() -> None:
    server = AsyncDnsServer()
    server.install_response_handler(OversizedNegativeCacheEntryHandler())
    server.run()


if __name__ == "__main__":
    main()
