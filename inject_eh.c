#include "inject_eh.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <getopt.h>
#include <net/if.h>
#include <netinet/ip6.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAP_DIR "/sys/fs/bpf/"
#define _STR(a) #a
#define STR(a) _STR(a)
#define MAP_PATH MAP_DIR STR(MAP_NAME)
#define USER_DEBUG(x, ...)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        fprintf(stdout, "\033[32m[DEBUG-USER]\033[0m ");                                                               \
        fprintf(stdout, x, ##__VA_ARGS__);                                                                             \
    } while (0)

static volatile sig_atomic_t exiting = 0;

static void sig_int(int signo)
{
    exiting = 1;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    return vfprintf(stderr, format, args);
}

char ifname[IF_NAMESIZE];
struct eh_t eh = {};

int map_inject_eh()
{
    int fd, ret;
    unsigned int key = 0;

    /* Retrieve the array map */
    fd = bpf_obj_get(MAP_PATH);
    if (fd < 0)
    {
        fprintf(stderr, "Error opening map: %s\n", strerror(errno));
        return 1;
    }
    USER_DEBUG("Opened map %s successfully\n", MAP_PATH);

    /* Apply changes with lock */
    struct eh_t exist_eh;
    ret = bpf_map_lookup_elem(fd, &key, &exist_eh);
    if (ret != 0)
    {
        fprintf(stderr, "Key %u does not exist in map, creating new entry\n", key);
        ret = bpf_map_update_elem(fd, &key, &eh, BPF_ANY);
    }
    else
    {
        ret = bpf_map_update_elem(fd, &key, &eh, BPF_EXIST);
    }

    if (ret)
    {
        fprintf(stderr, "Error updating map: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    USER_DEBUG("Injected EH successfully\n");

    close(fd);
    return 0;
}

void showHelp(const char *programName)
{
    printf("Usage: %s [options] hex-format-EH-chain\n", programName);
    printf("Options:\n");
    printf("  -i, --interface <name> Specify interface name\n");
    printf("  -n, --ip6nxt <num>     The protocol number of the first EH in injected EH chain\n");
    printf("  -f, --offset <num>     The \"Next Header\" field of the last EH in injected EH chain\n");
    printf("  -h, --help             Show the help message\n");
    printf("\n");
    exit(-1);
}

// 定义长选项
// clang-format off
static struct option long_options[] = {
    {"interface",    required_argument, 0, 'i'},
    {"ip6nxt",       required_argument, 0, 'n'},
    {"offset",       required_argument, 0, 'f'},
    {"help",         no_argument,       0, 'h'},
    {0, 0, 0, 0}
};
// clang-format on

int parse_args(int argc, char **argv)
{
    /**
        if_name
        char ip6nxt;
        unsigned int off_last_nxt;
        bytes
    */
    const char *programName = argv[0];

    int opt;
    int option_index = 0;

    // flags
    int if_set = false, ip6nxt_set = false, off_last_nxt_set = false;

    // 解析选项
    while ((opt = getopt_long(argc, argv, "i:n:f:l:h", long_options, &option_index)) != -1)
    {
        switch (opt)
        {
        case 'i': {
            strcpy(ifname, optarg);
            if_set = true;
            break;
        }
        case 'n': {
            eh.ip6nxt = atoi(optarg);
            ip6nxt_set = true;
            break;
        }
        case 'f': {
            eh.off_last_nxt = atoi(optarg);
            off_last_nxt_set = true;
            break;
        }
        case 'h': {
            showHelp(programName);
            break;
        }
        }
    }
    if (!if_set)
    {
        fprintf(stderr, "Please specify the interface\n");
        return 1;
    }
    if (!ip6nxt_set)
    {
        fprintf(stderr, "Please specify the protocol number of the first EH in injected EH chain\n");
        return 1;
    }
    if (!off_last_nxt_set)
    {
        fprintf(stderr, "Please specify the \"Next Header\" field of the last EH in injected EH chain\n");
        return 1;
    }
    char *hex_ptr = argv[optind];
    fprintf(stderr, "hex: %s, hex len: %lu\n", hex_ptr, strlen(hex_ptr));
    if (strlen(hex_ptr) % 2 != 0)
    {
        fprintf(stderr, "The length of hex-format injected EH chain must be even\n");
        return 1;
    }
    // get length
    eh.len = strlen(hex_ptr) / 2;
    if (eh.len > MAX_BYTES)
    {
        fprintf(stderr, "The length of injected EH chain is too long, must smaller than %d\n", MAX_BYTES);
        return 1;
    }

    for (int i = 0; i < eh.len; i++)
    {
        char hex[3];
        hex[0] = hex_ptr[i * 2];
        hex[1] = hex_ptr[i * 2 + 1];
        hex[2] = '\0';
        eh.bytes[i] = strtol(hex, NULL, 16);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (parse_args(argc, argv))
        return 1;

    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    int ifindex, prog_fd, err = 0;

    libbpf_set_print(libbpf_print_fn);

    // 获取网卡索引
    ifindex = if_nametoindex(ifname);
    if (!ifindex)
    {
        fprintf(stderr, "Failed to get ifindex for %s: %s\n", ifname, strerror(errno));
        return 1;
    }
    USER_DEBUG("Got ifindex %d for %s\n", ifindex, ifname);

    obj = bpf_object__open_file("./inject_eh.bpf.o", NULL);
    if (libbpf_get_error(obj))
    {
        fprintf(stderr, "Failed to open BPF object\n");
        return 1;
    }
    USER_DEBUG("Opened BPF object successfully\n");

    // 加载BPF程序
    err = bpf_object__load(obj);
    if (err)
    {
        fprintf(stderr, "Failed to load BPF object: %d\n", err);
        goto cleanup;
    }
    USER_DEBUG("Loaded BPF program successfully\n");

    // map injected eh
    if (map_inject_eh())
    {
        goto cleanup;
    }

    // 查找程序
    prog = bpf_object__find_program_by_name(obj, "tc_egress");
    if (!prog)
    {
        fprintf(stderr, "Failed to find BPF program\n");
        goto cleanup;
    }
    USER_DEBUG("Found BPF program %s\n", bpf_program__name(prog));

    prog_fd = bpf_program__fd(prog);

    // TC hook
    DECLARE_LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = if_nametoindex(ifname), .attach_point = BPF_TC_EGRESS);
    USER_DEBUG("Creating TC hook\n");
    DECLARE_LIBBPF_OPTS(bpf_tc_opts, opts, .prog_fd = bpf_program__fd(prog), .priority = 1, .handle = 1);
    USER_DEBUG("Creating TC opt\n");
    bool hook_created = false;

    // 创建hook
    err = bpf_tc_hook_create(&hook);
    if (!err)
        hook_created = true;
    if (err && err != -EEXIST)
    {
        fprintf(stderr, "Failed to create TC hook: %d\n", err);
        goto cleanup;
    }
    USER_DEBUG("Created TC hook successfully\n");

    // 附加程序
    err = bpf_tc_attach(&hook, &opts);
    if (err)
    {
        fprintf(stderr, "Failed to attach TC program: %d\n", err);
        goto cleanup;
    }
    USER_DEBUG("Attached TC program successfully\n");

    if (signal(SIGINT, sig_int) == SIG_ERR)
    {
        err = errno;
        fprintf(stderr, "Can't set signal handler: %s\n", strerror(errno));
        goto cleanup;
    }

    USER_DEBUG("Successfully started!.\n");
    USER_DEBUG("Running\n");

    while (!exiting)
    {
        sleep(1);
    }

    opts.flags = opts.prog_fd = opts.prog_id = 0;
    err = bpf_tc_detach(&hook, &opts);
    if (err)
    {
        fprintf(stderr, "Failed to detach TC: %d\n", err);
        goto cleanup;
    }

cleanup:
    if (hook_created)
    {
        bpf_tc_hook_destroy(&hook);
        USER_DEBUG("Destroyed TC hook successfully\n");
    }
    if (obj)
    {
        bpf_object__close(obj);
        USER_DEBUG("Closed BPF object successfully\n");
    }
    return -err;
}