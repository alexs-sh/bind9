#include <isc/result.h>

#include <dns/name.h>
#include <dns/compress.h>
#include <dns/rdata.h>
#include "dns/types.h"
#include "isc/util.h"

static unsigned int
name_length(const dns_name_t *name) {
	return name->length;
}

static isc_result_t
mem_tobuffer(isc_buffer_t *target, void *base, unsigned int length) {
	isc_region_t tr;

	if (length == 0U) {
		return ISC_R_SUCCESS;
	}

	isc_buffer_availableregion(target, &tr);
	if (length > tr.length) {
		return ISC_R_NOSPACE;
	}
	if (tr.base != base) {
		memmove(tr.base, base, length);
	}
	isc_buffer_add(target, length);
	return ISC_R_SUCCESS;
}


#define CALL_TOWIRE rdata, cctx, target

#define ARGS_TOWIRE \
	dns_rdata_t *rdata, dns_compress_t *cctx, isc_buffer_t *target

static isc_result_t
__attribute__((always_inline)) generic_towire_memmove_ge(dns_rdataclass_t rdclass, dns_rdatatype_t type, size_t min_length, dns_rdata_t *rdata, isc_buffer_t *target) {
	isc_region_t tr;

	// bool is_rdclass = rdclass == dns_rdataclass_any || rdclass == rdata->rdclass;
	// bool is_type = type == rdata->type;
	// bool is_min_len = rdata->length >= min_length;
	//
	// REQUIRE(is_rdclass && is_type && is_min_len);

	isc_buffer_availableregion(target, &tr);
	if (tr.length < rdata->length) {
		return ISC_R_NOSPACE;
	}
	memmove(tr.base, rdata->data, rdata->length);
	isc_buffer_add(target, rdata->length);
	return ISC_R_SUCCESS;
}

static isc_result_t
generic_towire_in_svcb(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);

	/*
	 * SvcPriority.
	 */
	dns_rdata_toregion(rdata, &region);
	RETERR(mem_tobuffer(target, region.base, 2));
	isc_region_consume(&region, 2);

	/*
	 * TargetName.
	 */
	dns_name_init(&name);
	dns_name_fromregion(&name, &region);
	RETERR(dns_name_towire(&name, cctx, target));
	isc_region_consume(&region, name_length(&name));

	/*
	 * SvcParams.
	 */
	return mem_tobuffer(target, region.base, region.length);
}

static isc_result_t
towire_any_tsig(ARGS_TOWIRE) {
	isc_region_t sr;
	dns_name_t name;

	REQUIRE(rdata->type == dns_rdatatype_tsig);
	REQUIRE(rdata->rdclass == dns_rdataclass_any);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_rdata_toregion(rdata, &sr);
	dns_name_init(&name);
	dns_name_fromregion(&name, &sr);
	RETERR(dns_name_towire(&name, cctx, target));
	isc_region_consume(&sr, name_length(&name));
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_ch_a(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t sregion;
	isc_region_t tregion;

	REQUIRE(rdata->type == dns_rdatatype_a);
	REQUIRE(rdata->rdclass == dns_rdataclass_ch);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);

	dns_rdata_toregion(rdata, &sregion);

	dns_name_fromregion(&name, &sregion);
	isc_region_consume(&sregion, name_length(&name));
	RETERR(dns_name_towire(&name, cctx, target));

	isc_buffer_availableregion(target, &tregion);
	if (tregion.length < 2) {
		return ISC_R_NOSPACE;
	}

	memmove(tregion.base, sregion.base, 2);
	isc_buffer_add(target, 2);
	return ISC_R_SUCCESS;
}


static isc_result_t
towire_afsdb(ARGS_TOWIRE) {
	isc_region_t tr;
	isc_region_t sr;
	dns_name_t name;

	REQUIRE(rdata->type == dns_rdatatype_afsdb);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	isc_buffer_availableregion(target, &tr);
	dns_rdata_toregion(rdata, &sr);
	if (tr.length < 2) {
		return ISC_R_NOSPACE;
	}
	memmove(tr.base, sr.base, 2);
	isc_region_consume(&sr, 2);
	isc_buffer_add(target, 2);

	dns_name_init(&name);
	dns_name_fromregion(&name, &sr);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_any_amtrelay_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_amtrelay);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &region);
	return mem_tobuffer(target, region.base, region.length);
}


static isc_result_t
towire_any_avc_tomem_ge0(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_avc);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_brid_tomem_ge1(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_brid);
	REQUIRE(rdata->length > 0);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_caa_tomem_ge3(ARGS_TOWIRE) {
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_caa);
	REQUIRE(rdata->length >= 3U);
	REQUIRE(rdata->data != NULL);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &region);
	return mem_tobuffer(target, region.base, region.length);
}


static isc_result_t
towire_any_cdnskey_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_cdnskey);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_cds_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_cds);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_cert_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_cert);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_cname(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_cname);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_any_csync_tomem_ge6(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_csync);
	REQUIRE(rdata->length >= 6);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_dlv_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_dlv);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_dname(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_dname);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_any_dnskey_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata != NULL);
	REQUIRE(rdata->type == dns_rdatatype_dnskey);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_doa_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t region;

	UNUSED(cctx);

	REQUIRE(rdata != NULL);
	REQUIRE(rdata->type == dns_rdatatype_doa);
	REQUIRE(rdata->length != 0);

	dns_rdata_toregion(rdata, &region);
	return mem_tobuffer(target, region.base, region.length);
}


static isc_result_t
towire_any_ds_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_ds);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_dsync(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_dsync);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);

	dns_rdata_toregion(rdata, &region);
	RETERR(mem_tobuffer(target, region.base, 5));
	isc_region_consume(&region, 5);

	dns_name_init(&name);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_any_eui48_tomem_eq6(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_eui48);
	REQUIRE(rdata->length == 6);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_eui64_tomem_eq8(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_eui64);
	REQUIRE(rdata->length == 8);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_gpos_tomem_ge1(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_gpos);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_hhit_tomem_ge1(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_hhit);
	REQUIRE(rdata->length > 0);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_hinfo_tomem_ge1(ARGS_TOWIRE) {
	UNUSED(cctx);

	REQUIRE(rdata->type == dns_rdatatype_hinfo);
	REQUIRE(rdata->length != 0);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_hip_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_hip);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &region);
	return mem_tobuffer(target, region.base, region.length);
}


static isc_result_t
towire_any_ipseckey_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_ipseckey);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &region);
	return mem_tobuffer(target, region.base, region.length);
}


static isc_result_t
towire_any_isdn_tomem_ge1(ARGS_TOWIRE) {
	UNUSED(cctx);

	REQUIRE(rdata->type == dns_rdatatype_isdn);
	REQUIRE(rdata->length != 0);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_key_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata != NULL);
	REQUIRE(rdata->type == dns_rdatatype_key);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_keydata_tomem_ge0(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_keydata);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_l32_tomem_eq6(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_l32);
	REQUIRE(rdata->length == 6);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_l64_tomem_eq10(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_l64);
	REQUIRE(rdata->length == 10);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_loc_tomem_ge1(ARGS_TOWIRE) {
	UNUSED(cctx);

	REQUIRE(rdata->type == dns_rdatatype_loc);
	REQUIRE(rdata->length != 0);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_lp_tomem_ge1(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_lp);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_mb(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_mb);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_md(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_md);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_mf(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_mf);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_mg(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_mg);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_minfo(ARGS_TOWIRE) {
	isc_region_t region;
	dns_name_t rmail;
	dns_name_t email;

	REQUIRE(rdata->type == dns_rdatatype_minfo);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&rmail);
	dns_name_init(&email);

	dns_rdata_toregion(rdata, &region);

	dns_name_fromregion(&rmail, &region);
	isc_region_consume(&region, name_length(&rmail));

	RETERR(dns_name_towire(&rmail, cctx, target));

	dns_name_fromregion(&rmail, &region);
	isc_region_consume(&region, rmail.length);

	return dns_name_towire(&rmail, cctx, target);
}


static isc_result_t
towire_mr(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_mr);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_mx(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_mx);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_rdata_toregion(rdata, &region);
	RETERR(mem_tobuffer(target, region.base, 2));
	isc_region_consume(&region, 2);

	dns_name_init(&name);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_naptr(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_naptr);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	/*
	 * Order, preference.
	 */
	dns_rdata_toregion(rdata, &sr);
	RETERR(mem_tobuffer(target, sr.base, 4));
	isc_region_consume(&sr, 4);

	/*
	 * Flags.
	 */
	RETERR(mem_tobuffer(target, sr.base, sr.base[0] + 1));
	isc_region_consume(&sr, sr.base[0] + 1);

	/*
	 * Service.
	 */
	RETERR(mem_tobuffer(target, sr.base, sr.base[0] + 1));
	isc_region_consume(&sr, sr.base[0] + 1);

	/*
	 * Regexp.
	 */
	RETERR(mem_tobuffer(target, sr.base, sr.base[0] + 1));
	isc_region_consume(&sr, sr.base[0] + 1);

	/*
	 * Replacement.
	 */
	dns_name_init(&name);
	dns_name_fromregion(&name, &sr);
	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_any_nid_tomem_eq10(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_nid);
	REQUIRE(rdata->length == 10);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_ninfo_tomem_ge0(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_ninfo);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_ns(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_ns);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_any_nsec3_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_nsec3);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_nsec3param_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_nsec3param);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_nsec(ARGS_TOWIRE) {
	isc_region_t sr;
	dns_name_t name;

	REQUIRE(rdata->type == dns_rdatatype_nsec);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_name_init(&name);
	dns_rdata_toregion(rdata, &sr);
	dns_name_fromregion(&name, &sr);
	isc_region_consume(&sr, name_length(&name));
	RETERR(dns_name_towire(&name, cctx, target));

	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_null_tomem_ge0(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_null);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_nxt(ARGS_TOWIRE) {
	isc_region_t sr;
	dns_name_t name;

	REQUIRE(rdata->type == dns_rdatatype_nxt);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_name_init(&name);
	dns_rdata_toregion(rdata, &sr);
	dns_name_fromregion(&name, &sr);
	isc_region_consume(&sr, name_length(&name));
	RETERR(dns_name_towire(&name, cctx, target));

	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_openpgpkey_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_openpgpkey);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_opt_tomem_ge0(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_opt);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_ptr(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_ptr);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_any_resinfo_tomem_ge0(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_resinfo);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_rkey_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata != NULL);
	REQUIRE(rdata->type == dns_rdatatype_rkey);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_rp(ARGS_TOWIRE) {
	isc_region_t region;
	dns_name_t rmail;
	dns_name_t email;

	REQUIRE(rdata->type == dns_rdatatype_rp);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_name_init(&rmail);
	dns_name_init(&email);

	dns_rdata_toregion(rdata, &region);

	dns_name_fromregion(&rmail, &region);
	isc_region_consume(&region, rmail.length);

	RETERR(dns_name_towire(&rmail, cctx, target));

	dns_name_fromregion(&rmail, &region);
	isc_region_consume(&region, rmail.length);

	return dns_name_towire(&rmail, cctx, target);
}


static isc_result_t
towire_rrsig(ARGS_TOWIRE) {
	isc_region_t sr;
	dns_name_t name;

	REQUIRE(rdata->type == dns_rdatatype_rrsig);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_rdata_toregion(rdata, &sr);
	/*
	 * type covered: 2
	 * algorithm: 1
	 * labels: 1
	 * original ttl: 4
	 * signature expiration: 4
	 * time signed: 4
	 * key footprint: 2
	 */
	RETERR(mem_tobuffer(target, sr.base, 18));
	isc_region_consume(&sr, 18);

	/*
	 * Signer.
	 */
	dns_name_init(&name);
	dns_name_fromregion(&name, &sr);
	isc_region_consume(&sr, name_length(&name));
	RETERR(dns_name_towire(&name, cctx, target));

	/*
	 * Signature.
	 */
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_rt(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;
	isc_region_t tr;

	REQUIRE(rdata->type == dns_rdatatype_rt);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	isc_buffer_availableregion(target, &tr);
	dns_rdata_toregion(rdata, &region);
	if (tr.length < 2) {
		return ISC_R_NOSPACE;
	}
	memmove(tr.base, region.base, 2);
	isc_region_consume(&region, 2);
	isc_buffer_add(target, 2);

	dns_name_init(&name);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_sig(ARGS_TOWIRE) {
	isc_region_t sr;
	dns_name_t name;

	REQUIRE(rdata->type == dns_rdatatype_sig);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_rdata_toregion(rdata, &sr);
	/*
	 * type covered: 2
	 * algorithm: 1
	 * labels: 1
	 * original ttl: 4
	 * signature expiration: 4
	 * time signed: 4
	 * key footprint: 2
	 */
	RETERR(mem_tobuffer(target, sr.base, 18));
	isc_region_consume(&sr, 18);

	/*
	 * Signer.
	 */
	dns_name_init(&name);
	dns_name_fromregion(&name, &sr);
	isc_region_consume(&sr, name_length(&name));
	RETERR(dns_name_towire(&name, cctx, target));

	/*
	 * Signature.
	 */
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_sink_tomem_ge3(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_sink);
	REQUIRE(rdata->length >= 3);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_smimea_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_smimea);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_soa(ARGS_TOWIRE) {
	isc_region_t sregion;
	isc_region_t tregion;
	dns_name_t mname;
	dns_name_t rname;

	REQUIRE(rdata->type == dns_rdatatype_soa);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, true);

	dns_name_init(&mname);
	dns_name_init(&rname);

	dns_rdata_toregion(rdata, &sregion);

	dns_name_fromregion(&mname, &sregion);
	isc_region_consume(&sregion, name_length(&mname));
	RETERR(dns_name_towire(&mname, cctx, target));

	dns_name_fromregion(&rname, &sregion);
	isc_region_consume(&sregion, name_length(&rname));
	RETERR(dns_name_towire(&rname, cctx, target));

	isc_buffer_availableregion(target, &tregion);
	if (tregion.length < 20) {
		return ISC_R_NOSPACE;
	}

	memmove(tregion.base, sregion.base, 20);
	isc_buffer_add(target, 20);
	return ISC_R_SUCCESS;
}


static isc_result_t
towire_any_spf_tomem_ge0(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_spf);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_sshfp_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_sshfp);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_ta_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_ta);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_talink(ARGS_TOWIRE) {
	isc_region_t sregion;
	dns_name_t prev;
	dns_name_t next;

	REQUIRE(rdata->type == dns_rdatatype_talink);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);

	dns_name_init(&prev);
	dns_name_init(&next);

	dns_rdata_toregion(rdata, &sregion);

	dns_name_fromregion(&prev, &sregion);
	isc_region_consume(&sregion, name_length(&prev));
	RETERR(dns_name_towire(&prev, cctx, target));

	dns_name_fromregion(&next, &sregion);
	isc_region_consume(&sregion, name_length(&next));
	return dns_name_towire(&next, cctx, target);
}


static isc_result_t
towire_tkey(ARGS_TOWIRE) {
	isc_region_t sr;
	dns_name_t name;

	REQUIRE(rdata->type == dns_rdatatype_tkey);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	/*
	 * Algorithm.
	 */
	dns_rdata_toregion(rdata, &sr);
	dns_name_init(&name);
	dns_name_fromregion(&name, &sr);
	RETERR(dns_name_towire(&name, cctx, target));
	isc_region_consume(&sr, name_length(&name));

	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_tlsa_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_tlsa);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_any_txt_tomem_ge0(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_txt);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_uri_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_uri);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &region);
	return mem_tobuffer(target, region.base, region.length);
}


static isc_result_t
towire_any_wallet_tomem_ge0(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_wallet);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_x25_tomem_ge1(ARGS_TOWIRE) {
	UNUSED(cctx);

	REQUIRE(rdata->type == dns_rdatatype_x25);
	REQUIRE(rdata->length != 0);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_any_zonemd_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_zonemd);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_hs_a_tomem_eq4(ARGS_TOWIRE) {
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_a);
	REQUIRE(rdata->rdclass == dns_rdataclass_hs);
	REQUIRE(rdata->length == 4);

	UNUSED(cctx);

	isc_buffer_availableregion(target, &region);
	if (region.length < rdata->length) {
		return ISC_R_NOSPACE;
	}
	memmove(region.base, rdata->data, rdata->length);
	isc_buffer_add(target, 4);
	return ISC_R_SUCCESS;
}


static isc_result_t
towire_in_a6(ARGS_TOWIRE) {
	isc_region_t sr;
	dns_name_t name;
	unsigned char prefixlen;
	unsigned char octets;

	REQUIRE(rdata->type == dns_rdatatype_a6);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_rdata_toregion(rdata, &sr);
	prefixlen = sr.base[0];
	INSIST(prefixlen <= 128);

	octets = 1 + 16 - prefixlen / 8;
	RETERR(mem_tobuffer(target, sr.base, octets));
	isc_region_consume(&sr, octets);

	if (prefixlen == 0) {
		return ISC_R_SUCCESS;
	}

	dns_name_init(&name);
	dns_name_fromregion(&name, &sr);
	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_in_a_tomem_eq4(ARGS_TOWIRE) {
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_a);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length == 4);

	UNUSED(cctx);

	isc_buffer_availableregion(target, &region);
	if (region.length < rdata->length) {
		return ISC_R_NOSPACE;
	}
	memmove(region.base, rdata->data, rdata->length);
	isc_buffer_add(target, 4);
	return ISC_R_SUCCESS;
}


static isc_result_t
towire_in_aaaa_tomem_eq16(ARGS_TOWIRE) {
	isc_region_t region;

	UNUSED(cctx);

	REQUIRE(rdata->type == dns_rdatatype_aaaa);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length == 16);

	isc_buffer_availableregion(target, &region);
	if (region.length < rdata->length) {
		return ISC_R_NOSPACE;
	}
	memmove(region.base, rdata->data, rdata->length);
	isc_buffer_add(target, 16);
	return ISC_R_SUCCESS;
}


static isc_result_t
towire_in_apl_tomem_ge0(ARGS_TOWIRE) {
	UNUSED(cctx);

	REQUIRE(rdata->type == dns_rdatatype_apl);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_in_atma_tomem_ge1(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_atma);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_in_dhcid_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_dhcid);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}


static isc_result_t
towire_in_eid_tomem_ge1(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_eid);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_in_https(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_https);
	REQUIRE(rdata->length != 0);

	return generic_towire_in_svcb(CALL_TOWIRE);
}


static isc_result_t
towire_in_kx(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_kx);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_rdata_toregion(rdata, &region);
	RETERR(mem_tobuffer(target, region.base, 2));
	isc_region_consume(&region, 2);

	dns_name_init(&name);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_in_nimloc_tomem_ge1(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_nimloc);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_in_nsap_ptr(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_nsap_ptr);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	dns_name_init(&name);
	dns_rdata_toregion(rdata, &region);
	dns_name_fromregion(&name, &region);

	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_in_nsap_tomem_ge1(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_nsap);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	UNUSED(cctx);

	return mem_tobuffer(target, rdata->data, rdata->length);
}


static isc_result_t
towire_in_px(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t region;

	REQUIRE(rdata->type == dns_rdatatype_px);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	/*
	 * Preference.
	 */
	dns_rdata_toregion(rdata, &region);
	RETERR(mem_tobuffer(target, region.base, 2));
	isc_region_consume(&region, 2);

	/*
	 * MAP822.
	 */
	dns_name_init(&name);
	dns_name_fromregion(&name, &region);
	RETERR(dns_name_towire(&name, cctx, target));
	isc_region_consume(&region, name_length(&name));

	/*
	 * MAPX400.
	 */
	dns_name_init(&name);
	dns_name_fromregion(&name, &region);
	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_in_srv(ARGS_TOWIRE) {
	dns_name_t name;
	isc_region_t sr;

	REQUIRE(rdata->type == dns_rdatatype_srv);
	REQUIRE(rdata->length != 0);

	dns_compress_setpermitted(cctx, false);
	/*
	 * Priority, weight, port.
	 */
	dns_rdata_toregion(rdata, &sr);
	RETERR(mem_tobuffer(target, sr.base, 6));
	isc_region_consume(&sr, 6);

	/*
	 * Target.
	 */
	dns_name_init(&name);
	dns_name_fromregion(&name, &sr);
	return dns_name_towire(&name, cctx, target);
}


static isc_result_t
towire_in_svcb(ARGS_TOWIRE) {
	REQUIRE(rdata->type == dns_rdatatype_svcb);
	REQUIRE(rdata->length != 0);

	return generic_towire_in_svcb(CALL_TOWIRE);
}


static isc_result_t
towire_in_wks_tomem_ge1(ARGS_TOWIRE) {
	isc_region_t sr;

	UNUSED(cctx);

	REQUIRE(rdata->type == dns_rdatatype_wks);
	REQUIRE(rdata->rdclass == dns_rdataclass_in);
	REQUIRE(rdata->length != 0);

	dns_rdata_toregion(rdata, &sr);
	return mem_tobuffer(target, sr.base, sr.length);
}

isc_result_t
dns_rdata_towire(dns_rdata_t *rdata, dns_compress_t *cctx,
		 isc_buffer_t *target) {
	isc_result_t result = ISC_R_NOTIMPLEMENTED;
	bool use_default = false;
	isc_region_t tr;
	isc_buffer_t st;

	REQUIRE(rdata != NULL);
	REQUIRE(DNS_RDATA_VALIDFLAGS(rdata));

	/*
	 * Some DynDNS meta-RRs have empty rdata.
	 */
	if ((rdata->flags & DNS_RDATA_UPDATE) != 0) {
		INSIST(rdata->length == 0);
		return ISC_R_SUCCESS;
	}

	st = *target;

	switch (rdata->type) {
	case ((dns_rdatatype_t)dns_rdatatype_a):
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_a_tomem_eq4(rdata, cctx, target);
			break;
		case 3:
			result = towire_ch_a(rdata, cctx, target);
			break;
		case 4:
			result = towire_hs_a_tomem_eq4(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case ((dns_rdatatype_t)dns_rdatatype_ns):
		result = towire_ns(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_md):
		result = towire_md(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_mf):
		result = towire_mf(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_cname):
		result = towire_cname(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_soa):
		result = towire_soa(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_mb):
		result = towire_mb(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_mg):
		result = towire_mg(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_mr):
		result = towire_mr(rdata, cctx, target);
		break;
	case 11:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_wks_tomem_ge1(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case ((dns_rdatatype_t)dns_rdatatype_ptr):
		result = towire_ptr(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_minfo):
		result = towire_minfo(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_mx):
		result = towire_mx(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_rp):
		result = towire_rp(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_afsdb):
		result = towire_afsdb(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_rt):
		result = towire_rt(rdata, cctx, target);
		break;
	case 22:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_nsap_tomem_ge1(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case 23:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_nsap_ptr(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case ((dns_rdatatype_t)dns_rdatatype_sig):
		result = towire_sig(rdata, cctx, target);
		break;
	case 26:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_px(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case 28:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_aaaa_tomem_eq16(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case ((dns_rdatatype_t)dns_rdatatype_nxt):
		result = towire_nxt(rdata, cctx, target);
		break;
	case 31:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_eid_tomem_ge1(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case 32:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_nimloc_tomem_ge1(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case 33:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_srv(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case 34:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_atma_tomem_ge1(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case 35:
		result = towire_naptr(rdata, cctx, target);
		break;
	case 36:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_kx(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case 38:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_a6(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case ((dns_rdatatype_t)dns_rdatatype_dname):
		result = towire_dname(rdata, cctx, target);
		break;
	case 42:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_apl_tomem_ge0(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case ((dns_rdatatype_t)dns_rdatatype_rrsig):
		result = towire_rrsig(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_nsec):
		result = towire_nsec(rdata, cctx, target);
		break;
	case 49:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_dhcid_tomem_ge1(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case ((dns_rdatatype_t)dns_rdatatype_talink):
		result = towire_talink(rdata, cctx, target);
		break;
	case 64:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_svcb(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case 65:
		switch (rdata->rdclass) {
		case 1:
			result = towire_in_https(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;
	case ((dns_rdatatype_t)dns_rdatatype_dsync):
		result = towire_dsync(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_nid):
		result = towire_any_nid_tomem_eq10(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_l32):
		result = towire_any_l32_tomem_eq6(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_l64):
		result = towire_any_l64_tomem_eq10(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_eui48):
		result = towire_any_eui48_tomem_eq6(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_eui64):
		result = towire_any_eui64_tomem_eq8(rdata, cctx, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_tkey):
		result = towire_tkey(rdata, cctx, target);
		break;
	case 250:
		switch (rdata->rdclass) {
		case 255:
			result = towire_any_tsig(rdata, cctx, target);
			break;
		default:
			use_default = 1;
			break;
		}
		break;

	// ================================================================ //
	case ((dns_rdatatype_t)dns_rdatatype_null):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_null, 0, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_txt):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_txt, 0, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_opt):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_opt, 0, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_ninfo):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_ninfo, 0, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_spf):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_spf, 0, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_avc):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_avc, 0, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_resinfo):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_resinfo, 0, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_wallet):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_wallet, 0, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_keydata):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_keydata, 0, rdata, target);
		break;
	
	// ================================================================ //
	
	case ((dns_rdatatype_t)dns_rdatatype_hinfo):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_hinfo, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_x25):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_x25, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_isdn):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_isdn, 1, rdata, target);
		break;
	case 27:
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_gpos, 1, rdata, target);
		break;
	case 37:
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_cert, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_key):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_key, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_loc):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_loc, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_ds):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_ds, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_sshfp):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_sshfp, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_ipseckey):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_ipseckey, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_dnskey):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_dnskey, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_nsec3):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_nsec3, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_nsec3param):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_nsec3param, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_tlsa):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_tlsa, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_smimea):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_smimea, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_hip):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_hip, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_rkey):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_rkey, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_cds):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_cds, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_cdnskey):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_cdnskey, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_openpgpkey):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_openpgpkey, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_zonemd):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_zonemd, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_hhit):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_hhit, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_brid):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_brid, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_lp):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_lp, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_uri):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_uri, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_doa):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_doa, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_amtrelay):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_amtrelay, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_ta):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_ta, 1, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_dlv):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_dlv, 1, rdata, target);
		break;

	// ================================================================ //
	
	case ((dns_rdatatype_t)dns_rdatatype_sink):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_sink, 3, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_csync):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_csync, 6, rdata, target);
		break;
	case ((dns_rdatatype_t)dns_rdatatype_caa):
		result = generic_towire_memmove_ge(dns_rdataclass_any, dns_rdatatype_caa, 3, rdata, target);
		break;

	default:
		use_default = 1;
		break;
	}

	if (use_default) {
		isc_buffer_availableregion(target, &tr);
		if (tr.length < rdata->length) {
			return ISC_R_NOSPACE;
		}
		memmove(tr.base, rdata->data, rdata->length);
		isc_buffer_add(target, rdata->length);
		return ISC_R_SUCCESS;
	}
	if (result != ISC_R_SUCCESS) {
		*target = st;
		dns_compress_rollback(cctx, target->used);
	}
	return result;
}
