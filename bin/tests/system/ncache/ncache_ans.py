"""
Copyright (C) Internet Systems Consortium, Inc. ("ISC")

SPDX-License-Identifier: MPL-2.0

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0.  If a copy of the MPL was not distributed with this
file, you can obtain one at https://mozilla.org/MPL/2.0/.

See the COPYRIGHT file distributed with this work for additional
information regarding copyright ownership.
"""

# The negative cache record that dns_ncache_add() builds for a response looks
# like this:
#
#     owner name | type | trust | count | count * (rdlen | rdata)
#
# Its length used to be stored without a range check in a 16-bit field, so a
# record of exactly 65536 bytes was recorded as being 0 bytes long, which was
# small enough to pass the size checks that would otherwise have rejected it.
#
# The sizes below are chosen so that the record comes out at exactly that
# length.  Each SOA takes 24 bytes on the wire but 530 bytes once stored,
# because both MNAME and RNAME are compression pointers to the 255-byte QNAME;
# SOA is the only usable type here, as NSEC and RRSIG forbid decompression.

SOA_COUNT = 123

_PREFIX_LABELS = ["a" * 39, "b" * 39, "c" * 39, "d" * 39]
_OWNER_LABELS = ["e" * 42, "f" * 42, "example"]


def _encode(labels):
    return b"".join(bytes([len(lab)]) + lab.encode() for lab in labels) + b"\x00"


# The SOA owner is a suffix of the QNAME, so it can be sent as a compression
# pointer, and it stays in bailiwick of the zone the resolver is asking about.
TRIGGER_WIRE = _encode(_PREFIX_LABELS + _OWNER_LABELS)
OWNER_WIRE = _encode(_OWNER_LABELS)

TRIGGER = ".".join(_PREFIX_LABELS + _OWNER_LABELS) + "."

# The question section starts at offset 12.
OWNER_OFFSET = 12 + len(TRIGGER_WIRE) - len(OWNER_WIRE)

_SOA_RDLEN = 2 * len(TRIGGER_WIRE) + 20
_RECORD_SIZE = len(OWNER_WIRE) + 5 + SOA_COUNT * (2 + _SOA_RDLEN)

assert len(TRIGGER_WIRE) == 255, "the QNAME has to be as long as possible"
assert _RECORD_SIZE == 65536, f"record is {_RECORD_SIZE} bytes, not 65536"
