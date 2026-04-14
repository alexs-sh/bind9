/*
 * Copyright (C) Internet Systems Consortium, Inc. ("ISC")
 *
 * SPDX-License-Identifier: MPL-2.0
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, you can obtain one at https://mozilla.org/MPL/2.0/.
 *
 * See the COPYRIGHT file distributed with this work for additional
 * information regarding copyright ownership.
 */

#include <inttypes.h>
#include <sched.h> /* IWYU pragma: keep */
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define UNIT_TESTING
#include <cmocka.h>

#include <isc/buffer.h>
#include <isc/commandline.h>
#include <isc/lib.h>
#include <isc/mem.h>
#include <isc/os.h>
#include <isc/util.h>

#include <dns/fixedname.h>
#include <dns/lib.h>
#include <dns/name.h>

#include <tests/dns.h>

/*
 * Access the inaddr172names array from name.c for testing.
 * The array contains the 172.in-addr.arpa RFC 1918 private
 * address space reverse DNS zones.
 */
extern const dns_name_t inaddr172names[16];

/*
 * Test that the inaddr172names array in name.c is sorted according to
 * dns_name_compare(). This is important for potential future optimizations
 * that might use binary search.
 */
ISC_RUN_TEST_IMPL(inaddr172names_sorted) {
	UNUSED(state);

	for (size_t i = 0; i < ARRAY_SIZE(inaddr172names) - 1; i++) {
		int cmp = dns_name_compare(&inaddr172names[i],
					   &inaddr172names[i + 1]);

		/*
		 * Each name should be less than the next name (cmp < 0)
		 * for the array to be properly sorted.
		 */
		if (cmp >= 0) {
			char buf1[DNS_NAME_FORMATSIZE];
			char buf2[DNS_NAME_FORMATSIZE];

			dns_name_format(&inaddr172names[i], buf1, sizeof(buf1));
			dns_name_format(&inaddr172names[i + 1], buf2,
					sizeof(buf2));
			fail_msg("inaddr172names array is not sorted: "
				 "names[%zu] (%s) >= names[%zu] (%s), cmp=%d",
				 i, buf1, i + 1, buf2, cmp);
		}

		assert_true(cmp < 0);
	}
}

/*
 * Test that dns_name_isrfc1918() correctly identifies RFC 1918 names,
 * their subdomains, and rejects non-RFC1918 names.
 */

/* Subdomains of RFC1918 zones (should return true) */
static unsigned char sub_10[] = "\00210\007IN-ADDR\004ARPA";
static unsigned char sub_10_1[] = "\0011\00210\007IN-ADDR\004ARPA";
static unsigned char sub_10_1_2[] = "\0012\0011\00210\007IN-ADDR\004ARPA";
static unsigned char sub_10_1_2_3[] =
	"\0013\0012\0011\00210\007IN-ADDR\004ARPA";
static unsigned char sub_10_255_255_255[] =
	"\003255\003255\003255\00210\007IN-ADDR\004ARPA";

static unsigned char sub_172_16_1[] = "\0011\00216\003172\007IN-ADDR\004ARPA";
static unsigned char sub_172_20_1_2[] =
	"\0012\0011\00220\003172\007IN-ADDR\004ARPA";
static unsigned char sub_172_31_255[] =
	"\003255\00231\003172\007IN-ADDR\004ARPA";

static unsigned char sub_192_168[] = "\003168\003192\007IN-ADDR\004ARPA";
static unsigned char sub_192_168_1[] = "\0011\003168\003192\007IN-ADDR\004ARPA";
static unsigned char sub_192_168_1_2[] =
	"\0012\0011\003168\003192\007IN-ADDR\004ARPA";
static unsigned char sub_192_168_255_255[] =
	"\003255\003255\003168\003192\007IN-ADDR\004ARPA";

static const dns_name_t rfc1918_subdomains[] = {
	DNS_NAME_INITABSOLUTE(sub_10),
	DNS_NAME_INITABSOLUTE(sub_10_1),
	DNS_NAME_INITABSOLUTE(sub_10_1_2),
	DNS_NAME_INITABSOLUTE(sub_10_1_2_3),
	DNS_NAME_INITABSOLUTE(sub_10_255_255_255),
	DNS_NAME_INITABSOLUTE(sub_172_16_1),
	DNS_NAME_INITABSOLUTE(sub_172_20_1_2),
	DNS_NAME_INITABSOLUTE(sub_172_31_255),
	DNS_NAME_INITABSOLUTE(sub_192_168),
	DNS_NAME_INITABSOLUTE(sub_192_168_1),
	DNS_NAME_INITABSOLUTE(sub_192_168_1_2),
	DNS_NAME_INITABSOLUTE(sub_192_168_255_255),
};

/* Non-RFC1918 names (should return false) */
static unsigned char non_8_8_1_1[] = "\0011\0011\0018\0018\007IN-ADDR\004ARPA";
static unsigned char non_1_1_1_1[] = "\0011\0011\0011\0011\007IN-ADDR\004ARPA";
static unsigned char non_127_0_0_1[] =
	"\0011\0010\0010\003127\007IN-ADDR\004ARPA";
static unsigned char non_4_3_2_1[] = "\0011\0012\0013\0014\007IN-ADDR\004ARPA";

/* Wrong 172 ranges (not 16-31) */
static unsigned char non_172_15_0_1[] =
	"\0011\0010\00215\003172\007IN-ADDR\004ARPA";
static unsigned char non_172_32_0_1[] =
	"\0011\0010\00232\003172\007IN-ADDR\004ARPA";
static unsigned char non_172_0_0_1[] =
	"\0011\0010\0010\003172\007IN-ADDR\004ARPA";

/* Wrong 192 ranges (not 168) */
static unsigned char non_192_167_0_1[] =
	"\0011\0010\003167\003192\007IN-ADDR\004ARPA";
static unsigned char non_192_169_0_1[] =
	"\0011\0010\003169\003192\007IN-ADDR\004ARPA";
static unsigned char non_192_0_0_1[] =
	"\0011\0010\0010\003192\007IN-ADDR\004ARPA";

/* Completely different namespaces */
static unsigned char non_example_com[] = "\007example\003com";
static unsigned char non_www_example_com[] = "\003www\007example\003com";
static unsigned char non_ip6arpa[] = "\003IP6\004ARPA";
static unsigned char non_root[] = "";

static const dns_name_t non_rfc1918_names[] = {
	DNS_NAME_INITABSOLUTE(non_8_8_1_1),
	DNS_NAME_INITABSOLUTE(non_1_1_1_1),
	DNS_NAME_INITABSOLUTE(non_127_0_0_1),
	DNS_NAME_INITABSOLUTE(non_4_3_2_1),
	DNS_NAME_INITABSOLUTE(non_172_15_0_1),
	DNS_NAME_INITABSOLUTE(non_172_32_0_1),
	DNS_NAME_INITABSOLUTE(non_172_0_0_1),
	DNS_NAME_INITABSOLUTE(non_192_167_0_1),
	DNS_NAME_INITABSOLUTE(non_192_169_0_1),
	DNS_NAME_INITABSOLUTE(non_192_0_0_1),
	DNS_NAME_INITABSOLUTE(non_example_com),
	DNS_NAME_INITABSOLUTE(non_www_example_com),
	DNS_NAME_INITABSOLUTE(non_ip6arpa),
	DNS_NAME_INITABSOLUTE(non_root),
};

ISC_RUN_TEST_IMPL(rfc1918names_recognition) {
	UNUSED(state);

	/*
	 * Test 1: All names in inaddr172names array should return true
	 */
	for (size_t i = 0; i < ARRAY_SIZE(inaddr172names); i++) {
		bool is_rfc1918 = dns_name_isrfc1918(&inaddr172names[i]);
		dns_name_t which = dns_name_whichrfc1918(&inaddr172names[i]);

		if (!is_rfc1918 || dns_name_isempty(&which)) {
			char buf[DNS_NAME_FORMATSIZE];
			dns_name_format(&inaddr172names[i], buf, sizeof(buf));
			fail_msg("inaddr172names[%zu] (%s) should be RFC1918 "
				 "but returned false or empty name",
				 i, buf);
		}
		assert_true(is_rfc1918);
		assert_false(dns_name_isempty(&which));
	}

	/*
	 * Test 2: Subdomains of RFC1918 names should return true
	 */
	for (size_t i = 0; i < ARRAY_SIZE(rfc1918_subdomains); i++) {
		bool is_rfc1918 = dns_name_isrfc1918(&rfc1918_subdomains[i]);
		dns_name_t which =
			dns_name_whichrfc1918(&rfc1918_subdomains[i]);

		if (!is_rfc1918 || dns_name_isempty(&which)) {
			char buf[DNS_NAME_FORMATSIZE];
			dns_name_format(&rfc1918_subdomains[i], buf,
					sizeof(buf));
			fail_msg("Subdomain [%zu] (%s) should be RFC1918 but "
				 "returned false or empty name",
				 i, buf);
		}
		assert_true(is_rfc1918);
		assert_false(dns_name_isempty(&which));
	}

	/*
	 * Test 3: Non-RFC1918 names should return false
	 */
	for (size_t i = 0; i < ARRAY_SIZE(non_rfc1918_names); i++) {
		bool is_rfc1918 = dns_name_isrfc1918(&non_rfc1918_names[i]);
		dns_name_t which = dns_name_whichrfc1918(&non_rfc1918_names[i]);

		if (is_rfc1918 || !dns_name_isempty(&which)) {
			char buf[DNS_NAME_FORMATSIZE];
			dns_name_format(&non_rfc1918_names[i], buf,
					sizeof(buf));
			fail_msg("Non-RFC1918 name [%zu] (%s) should return "
				 "false and empty name but didn't",
				 i, buf);
		}
		assert_false(is_rfc1918);
		assert_true(dns_name_isempty(&which));
	}
}

ISC_TEST_LIST_START
ISC_TEST_ENTRY(inaddr172names_sorted)
ISC_TEST_ENTRY(rfc1918names_recognition)
ISC_TEST_LIST_END

ISC_TEST_MAIN
