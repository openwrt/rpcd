/*
 * rpcd - UBUS RPC server
 *
 *   Copyright (C) 2013-2014 Jo-Philipp Wich <jow@openwrt.org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <stdbool.h>
#include <libubus.h>

#include <rpcd/exec.h>
#include <rpcd/plugin.h>
#include <rpcd/session.h>
#include <sys/reboot.h>

static const struct rpc_daemon_ops *ops;

enum {
	RPC_P_USER,
	RPC_P_PASSWORD,
	__RPC_P_MAX
};

static const struct blobmsg_policy rpc_password_policy[__RPC_P_MAX] = {
	[RPC_P_USER]     = { .name = "user",     .type = BLOBMSG_TYPE_STRING },
	[RPC_P_PASSWORD] = { .name = "password", .type = BLOBMSG_TYPE_STRING },
};

enum {
	RPC_UPGRADE_KEEP,
	__RPC_UPGRADE_MAX
};

static const struct blobmsg_policy rpc_upgrade_policy[__RPC_UPGRADE_MAX] = {
	[RPC_UPGRADE_KEEP] = { .name = "keep",    .type = BLOBMSG_TYPE_BOOL },
};

enum {
	RPC_PACKAGELIST_ALL,
	__RPC_PACKAGELIST_MAX
};

static const struct blobmsg_policy rpc_packagelist_policy[__RPC_PACKAGELIST_MAX] = {
	[RPC_PACKAGELIST_ALL] = { .name = "all",    .type = BLOBMSG_TYPE_BOOL },
};

static int
rpc_errno_status(void)
{
	switch (errno)
	{
	case EACCES:
		return UBUS_STATUS_PERMISSION_DENIED;

	case ENOTDIR:
		return UBUS_STATUS_INVALID_ARGUMENT;

	case ENOENT:
		return UBUS_STATUS_NOT_FOUND;

	case EINVAL:
		return UBUS_STATUS_INVALID_ARGUMENT;

	default:
		return UBUS_STATUS_UNKNOWN_ERROR;
	}
}

static int
rpc_cgi_password_set(struct ubus_context *ctx, struct ubus_object *obj,
                       struct ubus_request_data *req, const char *method,
                       struct blob_attr *msg)
{
	pid_t pid;
	int fd, fds[2];
	struct stat s;
	struct blob_attr *tb[__RPC_P_MAX];
	ssize_t n;
	int ret;
	const char *const passwd = "/bin/passwd";
	const struct timespec ts = {0, 100 * 1000 * 1000};

	blobmsg_parse(rpc_password_policy, __RPC_P_MAX, tb,
	              blob_data(msg), blob_len(msg));

	if (!tb[RPC_P_USER] || !tb[RPC_P_PASSWORD])
		return UBUS_STATUS_INVALID_ARGUMENT;

	if (stat(passwd, &s))
		return UBUS_STATUS_NOT_FOUND;

	if (!(s.st_mode & S_IXUSR))
		return UBUS_STATUS_PERMISSION_DENIED;

	if (pipe(fds))
		return rpc_errno_status();

	switch ((pid = fork()))
	{
	case -1:
		close(fds[0]);
		close(fds[1]);
		return rpc_errno_status();

	case 0:
		uloop_done();

		dup2(fds[0], 0);
		close(fds[0]);
		close(fds[1]);

		if ((fd = open("/dev/null", O_RDWR)) > -1)
		{
			dup2(fd, 1);
			dup2(fd, 2);
			close(fd);
		}

		ret = chdir("/");
		if (ret < 0)
			_exit(127);

		if (execl(passwd, passwd,
		          blobmsg_data(tb[RPC_P_USER]), NULL))
			_exit(127);

	default:
		close(fds[0]);

		n = write(fds[1], blobmsg_data(tb[RPC_P_PASSWORD]),
		              blobmsg_data_len(tb[RPC_P_PASSWORD]) - 1);
		if (n < 0)
			return rpc_errno_status();

		n = write(fds[1], "\n", 1);
		if (n < 0)
			return rpc_errno_status();

		nanosleep(&ts, NULL);

		n = write(fds[1], blobmsg_data(tb[RPC_P_PASSWORD]),
		              blobmsg_data_len(tb[RPC_P_PASSWORD]) - 1);
		if (n < 0)
			return rpc_errno_status();
		n = write(fds[1], "\n", 1);
		if (n < 0)
			return rpc_errno_status();

		close(fds[1]);

		waitpid(pid, NULL, 0);

		return 0;
	}
}

static bool
is_all_or_world(const char *pkg, const char **world)
{
	/* compares null-terminated pkg with non-null-terminated world[i] */
	/* e.g., "my_pkg\0" == "my_pkg==1.2.3\n" => true */

	if (!world) return true;  /* handles 'all' case */

	const char *terminators = "\n@~<>="; /* man 5 apk-world */

	size_t i, c;
	const char *item;
	for (i = 0; *world[i]; i++) {
		item = world[i];
		for (c = 0; pkg[c] == item[c]; c++);
		if (pkg[c] == '\0' && strchr(terminators, item[c]))
			return true;
	}

	return false;
}

static bool
is_blank(const char *line)
{
	for (; *line; line++)
		if (!isspace((unsigned char)*line))
			return false;
	return true;
}

static int
rpc_sys_packagelist(struct ubus_context *ctx, struct ubus_object *obj,
                struct ubus_request_data *req, const char *method,
                struct blob_attr *msg)
{
	struct blob_attr *tb[__RPC_PACKAGELIST_MAX];
	bool all = false, provided = false;
	struct blob_buf buf = { 0 };
	/* line len = prefix(2) + content(512) + newline + null = 516 */
	char line[516], abi[128], pkg[128], ver[128];
	void *tbl;
	struct stat statbuf;
	const char **world = NULL;
	char *world_buf = NULL;
	size_t world_size = 0;
	char *token = NULL;

	/*
	 * Status file fields, /usr/lib/opkg/status vs /lib/apk/db/installed
	 *                        opkg              apk
	 * PACKAGE_ABIVERSION     "ABIVersion"      "g:openwrt:abiversion="
	 * PACKAGE_AUTOINSTALLED  "Auto-Installed"  package listed in 'world', not a db field
	 * PACKAGE_NAME           "Package"         "P"
	 * PACKAGE_PROVIDES       "Provides"        "p"
	 * PACKAGE_STATUS         "Status"          package listed in db, not a status value
	 * PACKAGE_VERSION        "Version"         "V"
	*/

	blobmsg_parse(rpc_packagelist_policy, __RPC_PACKAGELIST_MAX, tb,
	              blob_data(msg), blob_len(msg));

	if (tb[RPC_PACKAGELIST_ALL] && blobmsg_get_bool(tb[RPC_PACKAGELIST_ALL]))
		all = true;

	FILE *f = fopen("/lib/apk/db/installed", "r");
	if (!f)
		return UBUS_STATUS_NOT_FOUND;

	if (!all) {
		/* We return only those items appearing in 'world' file. */
		int world_fd = open("/etc/apk/world", O_RDONLY);
		if (world_fd == -1) {
			fclose(f);
			return rpc_errno_status();
		}

		if (fstat(world_fd, &statbuf) == -1) {
			close(world_fd);
			fclose(f);
			return rpc_errno_status();
		}

		world_size = statbuf.st_size + 1;
		if (world_size == 1) {
			/* 'world' file is malformed: empty */
			close(world_fd);
			fclose(f);
			return UBUS_STATUS_UNKNOWN_ERROR;
		}

		/*
		 * Read the whole file into a NUL terminated heap buffer.  The
		 * parser below relies on C string termination (a trailing NUL at
		 * world_buf[statbuf.st_size]); mmap() could not guarantee a
		 * readable byte at that offset when the file size is an exact
		 * multiple of the page size, which would fault with SIGBUS.
		 */
		world_buf = malloc(world_size);
		if (!world_buf) {
			close(world_fd);
			fclose(f);
			return UBUS_STATUS_UNKNOWN_ERROR;
		}

		size_t world_got = 0;
		while (world_got < (size_t)statbuf.st_size) {
			ssize_t rd = read(world_fd, world_buf + world_got,
			                  statbuf.st_size - world_got);
			if (rd < 0 && errno == EINTR)
				continue;
			if (rd <= 0)
				break;
			world_got += rd;
		}
		close(world_fd);

		if (world_got != (size_t)statbuf.st_size) {
			free(world_buf);
			fclose(f);
			return UBUS_STATUS_UNKNOWN_ERROR;
		}

		world_buf[statbuf.st_size] = '\0';

		if (world_buf[world_size-2] != '\n') {
			/* 'world' file is malformed: missing final newline */
			free(world_buf);
			fclose(f);
			return UBUS_STATUS_UNKNOWN_ERROR;
		}

		/* resulting 'world' pointer map looks like this:
		 * nstrs = 2 == count of newlines in buffer
		 * buf   = "pkg1\npkg2=1.2\n\0"
		 *          |     |         |
		 * world[0]-+     |         |
		 * world[1]-------+         |
		 * world[2]-----------------+
		 */

		size_t istr, nstrs;
		char *s;
		for (nstrs = 0, s = world_buf; s[nstrs]; s[nstrs] == '\n' ? nstrs++ : *s++);

		if (nstrs) {
			/* extra one in world for NULL sentinel */
			world = (const char **)calloc(nstrs+1, sizeof(char *));
			if (!world) {
				free(world_buf);
				fclose(f);
				return UBUS_STATUS_UNKNOWN_ERROR;
			}
			world[0] = world_buf;
			for (istr = 1, s = world_buf; *s; s++) {
				if (*s == '\n') {
					world[istr] = s + 1;
					istr++;
				}
			}
		}
	}

	blob_buf_init(&buf, 0);
	tbl = blobmsg_open_table(&buf, "packages");
	abi[0] = pkg[0] = ver[0] = '\0';

	while (fgets(line, sizeof(line), f)) {
		switch (line[0]) {
		case 'P':
			if (sscanf(line, "P: %127s", pkg) != 1)
				pkg[0] = '\0';
			break;
		case 'V':
			if (sscanf(line, "V: %127s", ver) != 1)
				ver[0] = '\0';
			break;
		case 'p':
			/* A continuation of a long line may also start with 'p' */
			if (all || line[1] != ':')
				break;
			for (token = strtok(line+2, " \n");
			     token && !provided;
			     token = strtok(NULL, " \n")) {
				/* Several packages may provide the same unversioned name, skip it */
				char *eq = strchr(token, '=');
				if (!eq)
					continue;
				*eq = '\0';
				provided = is_all_or_world(token, world);
			}
			break;
		case 'g':
			/* this is a custom tag, defined in include/package-pack.mk */
			token = strtok(line+2, " =\n");
			while (token) {
				if (strcmp(token, "openwrt:abiversion") == 0) {
					token = strtok(NULL, " =\n");
					if (token)
						strlcpy(abi, token, sizeof(abi));
					break;
				}
				token = strtok(NULL, " =\n");
			}
			break;
		default:
			if (is_blank(line)) {
				if (pkg[0] && ver[0]) {
					/* Need to check both ABI-versioned and non-versioned pkg */
					bool keep = provided || is_all_or_world(pkg, world);
					size_t plen = strlen(pkg), alen = strlen(abi);
					/* The ABI version is expected to be a suffix of the
					 * package name.  Guard against a malformed status file
					 * where it is longer, which would underflow the
					 * unsigned subtraction and write out of bounds. */
					if (abi[0] && alen <= plen) {
						pkg[plen - alen] = '\0';
						if (!keep)
							keep = is_all_or_world(pkg, world);
					}
					if (keep)
						blobmsg_add_string(&buf, pkg, ver);
				}
				abi[0] = pkg[0] = ver[0] = '\0';
				provided = false;
			}
			break;
		}
	}

	if (world)
		free(world);
	if (world_buf)
		free(world_buf);

	blobmsg_close_table(&buf, tbl);
	ubus_send_reply(ctx, req, buf.head);
	blob_buf_free(&buf);
	fclose(f);

	return 0;
}

static int
rpc_sys_upgrade_test(struct ubus_context *ctx, struct ubus_object *obj,
                       struct ubus_request_data *req, const char *method,
                       struct blob_attr *msg)
{
	const char *cmd[4] = { "sysupgrade", "--test", "/tmp/firmware.bin", NULL };
	return ops->exec(cmd, NULL, NULL, NULL, NULL, NULL, ctx, req);
}

static int
rpc_sys_upgrade_start(struct ubus_context *ctx, struct ubus_object *obj,
                        struct ubus_request_data *req, const char *method,
                        struct blob_attr *msg)
{
	struct blob_attr *tb[__RPC_UPGRADE_MAX];
	char * const cmd[4] = { "/sbin/sysupgrade", "-n", "/tmp/firmware.bin", NULL };
	char * const cmd_keep[3] = { "/sbin/sysupgrade", "/tmp/firmware.bin", NULL };
	char * const * c = cmd;

	blobmsg_parse(rpc_upgrade_policy, __RPC_UPGRADE_MAX, tb,
	              blob_data(msg), blob_len(msg));

	if (tb[RPC_UPGRADE_KEEP] && blobmsg_get_bool(tb[RPC_UPGRADE_KEEP]))
		c = cmd_keep;

	if (!fork()) {
		/* wait for the RPC call to complete */
		sleep(2);
		return execv(c[0], c);
	}

	return 0;
}

static int
rpc_sys_upgrade_clean(struct ubus_context *ctx, struct ubus_object *obj,
                        struct ubus_request_data *req, const char *method,
                        struct blob_attr *msg)
{
	if (unlink("/tmp/firmware.bin"))
		return rpc_errno_status();

	return 0;
}

static int
rpc_sys_factory(struct ubus_context *ctx, struct ubus_object *obj,
                 struct ubus_request_data *req, const char *method,
                 struct blob_attr *msg)
{
	char * const cmd[4] = { "/sbin/jffs2reset", "-y", "-r", NULL };

	if (!fork()) {
		/* wait for the RPC call to complete */
		sleep(2);
		return execv(cmd[0], cmd);
	}

	return 0;
}

static int
rpc_sys_reboot(struct ubus_context *ctx, struct ubus_object *obj,
                 struct ubus_request_data *req, const char *method,
                 struct blob_attr *msg)
{
	if (!fork()) {
		sync();
		sleep(2);
		reboot(RB_AUTOBOOT);
		while (1)
			;
	}

	return 0;
}

static int
rpc_sys_api_init(const struct rpc_daemon_ops *o, struct ubus_context *ctx)
{
	static const struct ubus_method sys_methods[] = {
		UBUS_METHOD("packagelist", rpc_sys_packagelist, rpc_packagelist_policy),
		UBUS_METHOD("password_set", rpc_cgi_password_set, rpc_password_policy),
		UBUS_METHOD_NOARG("upgrade_test", rpc_sys_upgrade_test),
		UBUS_METHOD("upgrade_start",      rpc_sys_upgrade_start,
		                                  rpc_upgrade_policy),
		UBUS_METHOD_NOARG("upgrade_clean", rpc_sys_upgrade_clean),
		UBUS_METHOD_NOARG("factory", rpc_sys_factory),
		UBUS_METHOD_NOARG("reboot", rpc_sys_reboot),
	};

	static struct ubus_object_type sys_type =
		UBUS_OBJECT_TYPE("rpcd-plugin-sys", sys_methods);

	static struct ubus_object obj = {
		.name = "rpc-sys",
		.type = &sys_type,
		.methods = sys_methods,
		.n_methods = ARRAY_SIZE(sys_methods),
	};

	ops = o;

	return ubus_add_object(ctx, &obj);
}

struct rpc_plugin rpc_plugin = {
	.init = rpc_sys_api_init
};
