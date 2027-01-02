/*
 * Copyright (C) 2008-2009 Martin Willi
 * Copyright (C) 2008 Tobias Brunner
 *
 * Copyright (C) secunet Security Networks AG
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

#include <string.h>

#include <library.h>
#include <utils/debug.h>

#include "auth_cfg_wrapper.h"

/**
 * Default timeout when fetching certificates via hash and URL
 */
#define DEFAULT_HASH_AND_URL_TIMEOUT 10

typedef struct private_auth_cfg_wrapper_t private_auth_cfg_wrapper_t;

/**
 * private data of auth_cfg_wrapper
 */
struct private_auth_cfg_wrapper_t {

	/**
	 * public functions
	 */
	auth_cfg_wrapper_t public;

	/**
	 * wrapped auth info
	 */
	auth_cfg_t *auth;
};

/**
 * enumerator for auth_cfg_wrapper_t.create_cert_enumerator()
 */
typedef struct {
	/** implements enumerator_t */
	enumerator_t public;
	/** inner enumerator from auth_cfg */
	enumerator_t *inner;
	/** wrapped auth round */
	auth_cfg_t *auth;
	/** enumerated cert type */
	certificate_type_t cert;
	/** enumerated key type */
	key_type_t key;
	/** enumerated id */
	identification_t *id;
} wrapper_enumerator_t;

/**
 * CVE-2026-132815: check the given hash-and-URL-supplied URL against the
 * configured allow-list of URL prefixes before fetching it.
 *
 * This URL comes from an IKEv2 CERT payload in hash-and-URL encoding and is
 * stored by the ike-cert-pre task before the peer's AUTH payload has been
 * verified, so an unauthenticated peer can otherwise make us fetch any
 * file://, http://, https:// or ftp:// URL it likes -- an SSRF against
 * loopback/link-local/internal/cloud-metadata endpoints, and (even with
 * hash_and_url disabled for that purpose) a way to tie up a worker thread
 * indefinitely against a server that accepts the connection but never
 * responds, since the fetch previously had no overall timeout. Fixed by
 * requiring an explicit, non-empty allow-list of URL prefixes (denying
 * everything if it's empty, matching upstream's default-deny) and by always
 * applying a bounded fetch timeout.
 *
 * Prefixes must end with '/'. The scheme://authority portion (RFC 3986) is
 * compared case-insensitively, the rest of the prefix case-sensitively.
 */
static bool hash_and_url_allowed(const char *url)
{
	enumerator_t *enumerator;
	char *prefixes, *prefix;
	bool allowed = FALSE;

	prefixes = lib->settings->get_str(lib->settings,
									  "%s.hash_and_url.allowed_urls", "",
									  lib->ns);
	enumerator = enumerator_create_token(prefixes, ",", " ");
	while (!allowed && enumerator->enumerate(enumerator, &prefix))
	{
		size_t plen, ci_len;
		const char *authority, *end;

		plen = strlen(prefix);
		if (!plen || prefix[plen - 1] != '/')
		{
			DBG1(DBG_CFG, "URL prefix '%s' does not end with '/', skipped",
				 prefix);
			continue;
		}
		/* determine the case-insensitive scheme://authority length */
		ci_len = plen;
		authority = strstr(prefix, "://");
		if (authority)
		{
			end = strpbrk(authority + 3, "/?#");
			if (end)
			{
				ci_len = (*end == '/') ? (size_t)(end - prefix) + 1
										: (size_t)(end - prefix);
			}
		}
		if (strlen(url) >= ci_len &&
			strncaseeq(url, prefix, ci_len) &&
			(plen <= ci_len || strneq(url + ci_len, prefix + ci_len,
									  plen - ci_len)))
		{
			allowed = TRUE;
		}
	}
	enumerator->destroy(enumerator);
	return allowed;
}

/**
 * Tries to fetch a certificate that was supplied as "Hash and URL"
 * (replaces rule type and value in place).
 */
static bool fetch_cert(wrapper_enumerator_t *enumerator,
					   auth_rule_t *rule, void **value)
{
	char *url = (char*)*value;
	chunk_t data;
	certificate_t *cert;
	u_int timeout;

	if (!url)
	{
		/* fetching the certificate previously failed */
		return FALSE;
	}

	if (!hash_and_url_allowed(url))
	{
		DBG1(DBG_CFG, "  fetching certificate from '%s' not allowed by "
			 "policy", url);
		/* we set the item to NULL, so we can skip it */
		enumerator->auth->replace(enumerator->auth, enumerator->inner,
								  *rule, NULL);
		return FALSE;
	}

	timeout = lib->settings->get_time(lib->settings,
									  "%s.hash_and_url.timeout",
									  DEFAULT_HASH_AND_URL_TIMEOUT, lib->ns);

	DBG1(DBG_CFG, "  fetching certificate from '%s' ...", url);
	if (lib->fetcher->fetch(lib->fetcher, url, &data,
							FETCH_TIMEOUT, timeout, FETCH_END) != SUCCESS)
	{
		DBG1(DBG_CFG, "  fetching certificate failed");
		/* we set the item to NULL, so we can skip it */
		enumerator->auth->replace(enumerator->auth, enumerator->inner,
								  *rule, NULL);
		return FALSE;
	}

	cert = lib->creds->create(lib->creds, CRED_CERTIFICATE, CERT_X509,
							  BUILD_BLOB_ASN1_DER, data, BUILD_END);
	free(data.ptr);

	if (!cert)
	{
		DBG1(DBG_CFG, "  parsing fetched certificate failed");
		/* we set the item to NULL, so we can skip it */
		enumerator->auth->replace(enumerator->auth, enumerator->inner,
								  *rule, NULL);
		return FALSE;
	}

	DBG1(DBG_CFG, "  fetched certificate \"%Y\"", cert->get_subject(cert));
	lib->credmgr->cache_cert(lib->credmgr, cert);

	if (*rule == AUTH_HELPER_IM_HASH_URL)
	{
		*rule = AUTH_HELPER_IM_CERT;
	}
	else
	{
		*rule = AUTH_HELPER_SUBJECT_CERT;
	}
	*value = cert;
	enumerator->auth->replace(enumerator->auth, enumerator->inner,
							  *rule, cert);
	return TRUE;
}

METHOD(enumerator_t, enumerate, bool,
	wrapper_enumerator_t *this, va_list args)
{
	auth_rule_t rule;
	certificate_t *current, **cert;
	public_key_t *public;

	VA_ARGS_VGET(args, cert);

	while (this->inner->enumerate(this->inner, &rule, &current))
	{
		if (rule == AUTH_HELPER_IM_HASH_URL ||
			rule == AUTH_HELPER_SUBJECT_HASH_URL)
		{	/* on-demand fetching of hash and url certificates */
			if (!fetch_cert(this, &rule, (void**)&current))
			{
				continue;
			}
		}
		else if (rule != AUTH_HELPER_SUBJECT_CERT &&
				 rule != AUTH_HELPER_IM_CERT &&
				 rule != AUTH_HELPER_REVOCATION_CERT &&
				 rule != AUTH_HELPER_AC_CERT)
		{	/* handle only HELPER certificates */
			continue;
		}
		if (this->cert != CERT_ANY && this->cert != current->get_type(current))
		{	/* CERT type requested, but does not match */
			continue;
		}
		public = current->get_public_key(current);
		if (this->key != KEY_ANY && !public)
		{	/* key type requested, but no public key */
			DESTROY_IF(public);
			continue;
		}
		if (this->key != KEY_ANY && public && this->key != public->get_type(public))
		{	/* key type requested, but public key has another type */
			DESTROY_IF(public);
			continue;
		}
		DESTROY_IF(public);
		if (this->id && !current->has_subject(current, this->id))
		{	/* subject requested, but does not match */
			continue;
		}
		*cert = current;
		return TRUE;
	}
	return FALSE;
}

METHOD(enumerator_t, wrapper_enumerator_destroy, void,
	wrapper_enumerator_t *this)
{
	this->inner->destroy(this->inner);
	free(this);
}

METHOD(credential_set_t, create_enumerator, enumerator_t*,
	private_auth_cfg_wrapper_t *this, certificate_type_t cert, key_type_t key,
	identification_t *id, bool trusted)
{
	wrapper_enumerator_t *enumerator;

	if (trusted)
	{
		return NULL;
	}
	INIT(enumerator,
		.public = {
			.enumerate = enumerator_enumerate_default,
			.venumerate = _enumerate,
			.destroy = _wrapper_enumerator_destroy,
		},
		.auth = this->auth,
		.cert = cert,
		.key = key,
		.id = id,
		.inner = this->auth->create_enumerator(this->auth),
	);
	return &enumerator->public;
}

METHOD(auth_cfg_wrapper_t, destroy, void,
	private_auth_cfg_wrapper_t *this)
{
	free(this);
}

/*
 * see header file
 */
auth_cfg_wrapper_t *auth_cfg_wrapper_create(auth_cfg_t *auth)
{
	private_auth_cfg_wrapper_t *this;

	INIT(this,
		.public = {
			.set = {
				.create_cert_enumerator = _create_enumerator,
				.create_shared_enumerator = (void*)return_null,
				.create_cdp_enumerator = (void*)return_null,
				.cache_cert = (void*)nop,
			},
			.destroy = _destroy,
		},
		.auth = auth,
	);

	return &this->public;
}
