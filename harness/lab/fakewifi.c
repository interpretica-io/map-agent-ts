/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Interpretica Unipessoal Lda */
/*
 * fakewifi: a stand-in for wifimngr in the map-agent lab.
 *
 * Usage: fakewifi <dir> <object>...
 *
 * Each object answers every method of its method list with the JSON
 * object in <dir>/<object>.<method>.json. A missing file gives an empty
 * table. The lab sets the state of the radios, BSSes and stations in
 * these files, so a test knows the state that the agent sees.
 *
 * It prints "fakewifi: ready" when its objects are up and "call: <object>
 * <method>" for each call: map-agent-ts reads these lines (decision D-10).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libubox/blobmsg_json.h>
#include <libubus.h>

static const char *dir;
static struct blob_buf bb;

static int fake_method(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	char path[512];

	printf("call: %s %s\n", obj->name, method);
	snprintf(path, sizeof(path), "%s/%s.%s.json", dir, obj->name, method);
	blob_buf_init(&bb, 0);
	blobmsg_add_json_from_file(&bb, path);
	ubus_send_reply(ctx, req, bb.head);
	return 0;
}

static const char *methods[] = {
	"status", "stats", "stations", "assoclist", "scanresults", "caps",
	"monitor_get", "monitor_add", "monitor_del", "disconnect",
	"subscribe_frame", "unsubscribe_frame", "request_neighbor",
	"request_btm", "add_neighbor", "del_neighbor", "list_neighbor",
	"chan_switch", "scan", "scan_ex", "acs", "start_cac", "stop_cac",
	"opclass_preferences", "measure_link", "mlo_links", "assoc_control",
	"restrict_sta", "send_action", "connect", "disconnect_ap",
};

int main(int argc, char **argv)
{
	struct ubus_method m[sizeof(methods) / sizeof(methods[0])];
	struct ubus_context *ctx;
	int i, n;

	if (argc < 3) {
		fprintf(stderr, "usage: fakewifi <dir> <object>...\n");
		return 2;
	}
	dir = argv[1];
	n = sizeof(methods) / sizeof(methods[0]);
	memset(m, 0, sizeof(m));
	for (i = 0; i < n; i++) {
		m[i].name = methods[i];
		m[i].handler = fake_method;
	}

	setvbuf(stdout, NULL, _IOLBF, 0);
	uloop_init();
	ctx = ubus_connect(NULL);
	if (!ctx) {
		fprintf(stderr, "fakewifi: no ubus\n");
		return 1;
	}
	ubus_add_uloop(ctx);

	for (i = 2; i < argc; i++) {
		struct ubus_object_type *t = calloc(1, sizeof(*t));
		struct ubus_object *o = calloc(1, sizeof(*o));

		t->name = argv[i];
		t->methods = m;
		t->n_methods = n;
		o->name = argv[i];
		o->type = t;
		o->methods = m;
		o->n_methods = n;
		if (ubus_add_object(ctx, o)) {
			fprintf(stderr, "fakewifi: cannot add %s\n", argv[i]);
			return 1;
		}
	}
	printf("fakewifi: ready\n");
	uloop_run();
	return 0;
}
