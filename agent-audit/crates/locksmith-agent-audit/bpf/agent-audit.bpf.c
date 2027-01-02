// SPDX-License-Identifier: GPL-2.0
// The kernel side of the recorder on Linux. It watches at the points where the kernel does the work, so it does not
// matter which system call, or io_uring, asked for it. It only reports the processes of an agent; the rest of the
// computer never leaves the kernel. It observes and never blocks.
//
// The kernel requires this file's licence to be GPL-compatible. It talks to the rest of the recorder only through maps.
// clang-format off: the order matters
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>
// The numbers of the system calls. Not through <asm/unistd.h>: a build for ARM on another computer finds the wrong ones.
#if defined(__TARGET_ARCH_x86)
#include <asm/unistd_64.h>
#else
#define __ARCH_WANT_RENAMEAT
#include <asm-generic/unistd.h>
#endif
// clang-format on

char LICENSE[] SEC("license") = "GPL";

// clang-format off: each part uses the ones before it
#include "kernel.h"
#include "programs.h"
#include "files.h"
#include "network.h"
#include "traffic.h"
#include "encrypted.h"
#include "calls.h"
// clang-format on
