// SPDX-License-Identifier: GPL-2.0

#include <bpf/btf.h>
#include <test_progs.h>

#include "attach_func_name.skel.h"

#define KSYM_NAME_LEN 512

static const struct bpf_insn insns[] = {
	BPF_MOV64_IMM(BPF_REG_0, 0),
	BPF_EXIT_INSN(),
};

/* Load a tracing program which attaches to the function named func */
static int load_tracing(const char *func, enum bpf_attach_type type, int prog_fd,
			int btf_obj_fd, __u32 btf_id)
{
	LIBBPF_OPTS(bpf_prog_load_opts, opts,
		.expected_attach_type = type,
		.attach_prog_fd = prog_fd,
		.attach_btf_obj_fd = btf_obj_fd,
		.attach_btf_id = btf_id,
		.attach_func_name = func,
	);

	return bpf_prog_load(BPF_PROG_TYPE_TRACING, NULL, "GPL", insns, ARRAY_SIZE(insns), &opts);
}

/* The fd of the BTF object named name, with its ID in id */
static int btf_obj_fd(const char *name, __u32 *id)
{
	struct bpf_btf_info info;
	char buf[64];
	__u32 len;
	int fd;

	*id = 0;
	while (!bpf_btf_get_next_id(*id, id)) {
		fd = bpf_btf_get_fd_by_id(*id);
		if (fd < 0)
			continue;
		memset(&info, 0, sizeof(info));
		info.name = ptr_to_u64(buf);
		info.name_len = sizeof(buf);
		len = sizeof(info);
		if (!bpf_btf_get_info_by_fd(fd, &info, &len) && !strcmp(buf, name))
			return fd;
		close(fd);
	}
	return -ENOENT;
}

/* The program is loaded, attached to the function btf_id of the BTF object btf_obj_id */
static void check_loaded(int fd, __u32 btf_obj_id, __u32 btf_id)
{
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);

	if (!ASSERT_GE(fd, 0, "load_tracing"))
		return;
	if (ASSERT_OK(bpf_prog_get_info_by_fd(fd, &info, &len), "bpf_prog_get_info_by_fd")) {
		ASSERT_EQ(info.attach_btf_obj_id, btf_obj_id, "attach_btf_obj_id");
		ASSERT_EQ(info.attach_btf_id, btf_id, "attach_btf_id");
	}
	close(fd);
}

/* The name of a vmlinux or a module function is looked up in its BTF */
static void check_kernel(const char *obj_name, const char *func)
{
	struct btf *vmlinux_btf, *btf = NULL;
	__u32 btf_obj_id;
	int obj_fd, fd;
	__s32 btf_id;

	vmlinux_btf = btf__load_vmlinux_btf();
	if (!ASSERT_OK_PTR(vmlinux_btf, "btf__load_vmlinux_btf"))
		return;

	obj_fd = btf_obj_fd(obj_name, &btf_obj_id);
	if (!ASSERT_GE(obj_fd, 0, "btf_obj_fd"))
		goto cleanup;

	btf = strcmp(obj_name, "vmlinux") ? btf__load_module_btf(obj_name, vmlinux_btf) : vmlinux_btf;
	if (!ASSERT_OK_PTR(btf, "btf"))
		goto cleanup_fd;
	btf_id = btf__find_by_name_kind(btf, func, BTF_KIND_FUNC);
	if (!ASSERT_GT(btf_id, 0, "btf__find_by_name_kind"))
		goto cleanup_btf;

	/* vmlinux is used when no BTF object is given */
	fd = load_tracing(func, BPF_TRACE_FENTRY, 0, btf == vmlinux_btf ? 0 : obj_fd, 0);
	check_loaded(fd, btf_obj_id, btf_id);

cleanup_btf:
	if (btf != vmlinux_btf)
		btf__free(btf);
cleanup_fd:
	close(obj_fd);
cleanup:
	btf__free(vmlinux_btf);
}

static void check_vmlinux(void)
{
	check_kernel("vmlinux", "bpf_fentry_test1");
}

static void check_module(void)
{
	if (!env.has_testmod) {
		test__skip();
		return;
	}
	check_kernel("bpf_testmod", "bpf_testmod_fentry_test1");
}

/* Names which can't be looked up, or which come with an ID or a multi attach */
static void check_refused(void)
{
	char long_name[KSYM_NAME_LEN + 1];
	struct attach_func_name *skel;
	int no_btf_fd, tgt_fd;

	ASSERT_EQ(load_tracing("no_such_func", BPF_TRACE_FENTRY, 0, 0, 0), -ENOENT, "no func");
	ASSERT_EQ(load_tracing("bpf_fentry_test1", BPF_TRACE_FENTRY, 0, 0, 1), -EINVAL,
		  "name and id");
	ASSERT_EQ(load_tracing("bpf_fentry_test1", BPF_TRACE_FENTRY_MULTI, 0, 0, 0), -EINVAL,
		  "multi");

	memset(long_name, 'a', KSYM_NAME_LEN);
	long_name[KSYM_NAME_LEN] = '\0';
	ASSERT_EQ(load_tracing(long_name, BPF_TRACE_FENTRY, 0, 0, 0), -ENAMETOOLONG, "too long");

	no_btf_fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", insns,
				  ARRAY_SIZE(insns), NULL);
	if (ASSERT_GE(no_btf_fd, 0, "load target without BTF")) {
		ASSERT_EQ(load_tracing("func", BPF_TRACE_FENTRY, no_btf_fd, 0, 0), -EINVAL,
			  "target without BTF");
		close(no_btf_fd);
	}

	skel = attach_func_name__open_and_load();
	if (!ASSERT_OK_PTR(skel, "attach_func_name__open_and_load"))
		return;
	tgt_fd = bpf_program__fd(skel->progs.attach_func_name_target);
	ASSERT_EQ(load_tracing("bpf_cast_to_kern_ctx", BPF_TRACE_FENTRY, tgt_fd, 0, 0), -EINVAL,
		  "extern");
	attach_func_name__destroy(skel);
}

void test_attach_func_name(void)
{
	if (test__start_subtest("vmlinux"))
		check_vmlinux();
	if (test__start_subtest("module"))
		check_module();
	if (test__start_subtest("refused"))
		check_refused();
}
