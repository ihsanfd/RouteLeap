// SPDX-License-Identifier: GPL-2.0-only
// Socket creation only. Never reject a socket, inspect content or retain tasks.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

// Field offsets are relocated against the running kernel's BTF by libbpf.
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
struct super_block { unsigned int s_dev; };
struct inode { unsigned long i_ino; struct super_block *i_sb; unsigned int i_nlink; };
struct qstr { const unsigned char *name; };
struct dentry { struct qstr d_name; };
struct path { struct dentry *dentry; };
struct file { struct inode *f_inode; struct path f_path; };
struct mm_struct { struct file *exe_file; };
struct task_struct { struct mm_struct *mm; };
#pragma clang attribute pop

struct identity {
    __u64 cookie, inode;
    __u32 device, uid;
    char name[256];
};
struct route {
    __u32 mark, dual_stack;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, struct identity);
    __type(value, struct route);
} identities SEC(".maps");

SEC("cgroup/sock_create")
int identify(struct bpf_sock *sk)
{
    if ((sk->family != 2 && sk->family != 10) ||
        (sk->protocol != 6 && sk->protocol != 17) || sk->mark)
        return 1;
    struct task_struct *task = (void *)bpf_get_current_task();
    struct file *exe = BPF_CORE_READ(task, mm, exe_file);
    if (!exe)
        return 1;
    const unsigned char *name = BPF_CORE_READ(exe, f_path.dentry, d_name.name);
    struct identity key = {};
    if (bpf_probe_read_kernel_str(key.name, sizeof(key.name), name) <= 1)
        return 1;
    key.cookie = bpf_get_netns_cookie(sk);
    key.uid = (__u32)bpf_get_current_uid_gid();
    struct inode *node = BPF_CORE_READ(exe, f_inode);
    if (node && BPF_CORE_READ(node, i_nlink) == 1) {
        key.device = BPF_CORE_READ(node, i_sb, s_dev);
        key.inode = BPF_CORE_READ(node, i_ino);
        if (key.inode) {
            struct route *exact = bpf_map_lookup_elem(&identities, &key);
            if (exact) {
                if (sk->family == 2 || exact->dual_stack)
                    sk->mark = exact->mark;
                return 1;
            }
        }
        key.device = 0;
        key.inode = 0;
    }
    struct route *all_names = bpf_map_lookup_elem(&identities, &key);
    if (all_names && (sk->family == 2 || all_names->dual_stack))
        sk->mark = all_names->mark;
    return 1;
}
char LICENSE[] SEC("license") = "GPL";
