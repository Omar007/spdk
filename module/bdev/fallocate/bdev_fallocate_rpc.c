/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2016 Intel Corporation.
 *   All rights reserved.
 *   Copyright (c) 2021 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 */

#include "spdk/log.h"
#include "spdk/rpc.h"
#include "spdk/string.h"
#include "spdk_internal/rpc_autogen.h"

#include "bdev_fallocate.h"

static void
rpc_bdev_fallocate_create(struct spdk_jsonrpc_request *request, const struct spdk_json_val *params)
{
	struct rpc_bdev_fallocate_create_ctx req = {};
	struct bdev_fallocate_create_opts opts = {};
	struct spdk_json_write_ctx *w = NULL;
	size_t i = 0;
	int rc = 0;

	if (spdk_json_decode_object(params, rpc_bdev_fallocate_create_decoders,
			SPDK_COUNTOF(rpc_bdev_fallocate_create_decoders), &req)) {
		SPDK_DEBUGLOG(bdev_malloc, "spdk_json_decode_object failed\n");
		spdk_jsonrpc_send_error_response(request, SPDK_JSONRPC_ERROR_INTERNAL_ERROR,
				"spdk_json_decode_object failed");
		goto cleanup;
	}

	opts.name = req.name;
	opts.uuid = req.uuid;
	opts.filename = req.filename;
	opts.size = req.size;
	opts.xattrs.count = req.xattrs.count;
	for (i = 0; i < req.xattrs.count; i++) {
		opts.xattrs.items[i].name = req.xattrs.items[i].name;
		opts.xattrs.items[i].value = req.xattrs.items[i].value;
	}

	rc = bdev_fallocate_create(&opts);
	if (rc != 0) {
		spdk_jsonrpc_send_error_response(request, rc, spdk_strerror(-rc));
		goto cleanup;
	}

	w = spdk_jsonrpc_begin_result(request);
	spdk_json_write_string(w, req.name);
	spdk_jsonrpc_end_result(request, w);

cleanup:
	free_rpc_bdev_fallocate_create(&req);
}
SPDK_RPC_REGISTER("bdev_fallocate_create", rpc_bdev_fallocate_create, SPDK_RPC_RUNTIME)



static void
rpc_bdev_fallocate_delete_cb(void *cb_arg, int bdeverrno)
{
	struct spdk_jsonrpc_request *request = cb_arg;

	if (bdeverrno == 0) {
		spdk_jsonrpc_send_bool_response(request, true);
	} else {
		spdk_jsonrpc_send_error_response(request, bdeverrno, spdk_strerror(-bdeverrno));
	}
}

static void
rpc_bdev_fallocate_delete(struct spdk_jsonrpc_request *request, const struct spdk_json_val *params)
{
	struct rpc_bdev_fallocate_delete_ctx req = {};
	struct bdev_fallocate_delete_opts opts = {};

	if (spdk_json_decode_object(params, rpc_bdev_fallocate_delete_decoders,
			SPDK_COUNTOF(rpc_bdev_fallocate_delete_decoders), &req)) {
		SPDK_DEBUGLOG(bdev_malloc, "spdk_json_decode_object failed\n");
		spdk_jsonrpc_send_error_response(request, SPDK_JSONRPC_ERROR_INTERNAL_ERROR,
				"spdk_json_decode_object failed");
		goto cleanup;
	}

	opts.name = req.name;

	bdev_fallocate_delete(&opts, rpc_bdev_fallocate_delete_cb, request);

cleanup:
	free_rpc_bdev_fallocate_delete(&req);
}
SPDK_RPC_REGISTER("bdev_fallocate_delete", rpc_bdev_fallocate_delete, SPDK_RPC_RUNTIME)



static void
rpc_bdev_fallocate_resize(struct spdk_jsonrpc_request *request, const struct spdk_json_val *params)
{
	struct rpc_bdev_fallocate_resize_ctx req = {};
	struct bdev_fallocate_resize_opts opts = {};
	int rc = 0;

	if (spdk_json_decode_object(params, rpc_bdev_fallocate_resize_decoders,
			SPDK_COUNTOF(rpc_bdev_fallocate_resize_decoders), &req)) {
		spdk_jsonrpc_send_error_response(request, SPDK_JSONRPC_ERROR_INTERNAL_ERROR,
				"spdk_json_decode_object failed");
		goto cleanup;
	}

	opts.name = req.name;
	opts.size = req.size;

	rc = bdev_fallocate_resize(&opts);
	if (rc != 0) {
		spdk_jsonrpc_send_error_response(request, rc, spdk_strerror(-rc));
		goto cleanup;
	}

	spdk_jsonrpc_send_bool_response(request, true);

cleanup:
	free_rpc_bdev_fallocate_resize(&req);
}
SPDK_RPC_REGISTER("bdev_fallocate_resize", rpc_bdev_fallocate_resize, SPDK_RPC_RUNTIME)



static void
rpc_bdev_fallocate_set_xattrs(struct spdk_jsonrpc_request *request, const struct spdk_json_val *params)
{
	struct rpc_bdev_fallocate_set_xattrs_ctx req = {};
	struct bdev_fallocate_set_xattrs_opts opts = {};
	size_t i = 0;
	int rc = 0;

	if (spdk_json_decode_object(params, rpc_bdev_fallocate_set_xattrs_decoders,
			SPDK_COUNTOF(rpc_bdev_fallocate_set_xattrs_decoders), &req)) {
		spdk_jsonrpc_send_error_response(request, SPDK_JSONRPC_ERROR_INTERNAL_ERROR,
				"spdk_json_decode_object failed");
		goto cleanup;
	}

	opts.name = req.name;
	opts.xattrs.count = req.xattrs.count;
	for (i = 0; i < req.xattrs.count; i++) {
		opts.xattrs.items[i].name = req.xattrs.items[i].name;
		opts.xattrs.items[i].value = req.xattrs.items[i].value;
	}

	rc = bdev_fallocate_set_xattrs(&opts);
	if (rc != 0) {
		spdk_jsonrpc_send_error_response(request, rc, spdk_strerror(-rc));
		goto cleanup;
	}

	spdk_jsonrpc_send_bool_response(request, true);

cleanup:
	free_rpc_bdev_fallocate_set_xattrs(&req);
}
SPDK_RPC_REGISTER("bdev_fallocate_set_xattrs", rpc_bdev_fallocate_set_xattrs, SPDK_RPC_RUNTIME)
