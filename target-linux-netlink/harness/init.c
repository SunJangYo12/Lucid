/* init.c - PID 1 harness for the lucid_fuzz syscall target.
 *
 * Layout matches Lucid's generic input-registration convention
 * (signature[16] @ +0x0, length @ +0x10, payload @ +0x18) so that
 * register_input()'s memory scan finds this buffer and Lucid can
 * mutate the payload in place between fuzzing iterations.
 *
 * Statically linked, no libc dependency beyond raw syscalls, so it
 * works as a minimal initramfs /init with no shell or utilities.
 */
#include <stdint.h>
#include <stddef.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <string.h>

#define LUCID_FUZZ_NR 463

#define LF_MAX_INPUT 4096
#define LF_PROTO_NETFILTER 2

struct lf_input_hdr {
	uint32_t total_len;
	uint32_t num_msgs;
} __attribute__((packed));

struct lf_msg_hdr {
	uint32_t protocol;
	uint32_t msg_len;
} __attribute__((packed));

struct harness_buf {
	unsigned char signature[16];
	unsigned long input_len;
	unsigned char payload[LF_MAX_INPUT];
} __attribute__((aligned(4096)));

static struct harness_buf g_buf;

/* Same convention as the earlier guest.s stub: a fixed 16-byte pattern
 * Lucid's register_input() searches for once, at startup.
 */
static const unsigned char kSignature[16] = {
	0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
	0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
};

static void build_seed(void)
{
	struct lf_input_hdr *hdr = (struct lf_input_hdr *)g_buf.payload;
	struct lf_msg_hdr *mh = (struct lf_msg_hdr *)(g_buf.payload + sizeof(*hdr));
	/* Minimal well-formed nfnetlink message: just an nlmsghdr-sized
	 * all-zero body, enough for nfnetlink_rcv() to parse the header
	 * and bail out cleanly. Lucid's mutator takes it from here.
	 */
	unsigned char *msg_data = g_buf.payload + sizeof(*hdr) + sizeof(*mh);
	size_t msg_len = 16;

	memset(g_buf.payload, 0, sizeof(g_buf.payload));
	hdr->num_msgs = 1;
	mh->protocol = LF_PROTO_NETFILTER;
	mh->msg_len = (uint32_t)msg_len;
	hdr->total_len = (uint32_t)(sizeof(*hdr) + sizeof(*mh) + msg_len);
	/* nlmsghdr.nlmsg_len = whole message length */
	msg_data[0] = (unsigned char)(msg_len & 0xff);
	msg_data[1] = (unsigned char)((msg_len >> 8) & 0xff);

	g_buf.input_len = hdr->total_len;
}

int main(void)
{
	memcpy(g_buf.signature, kSignature, sizeof(kSignature));
	build_seed();

	for (;;) {
		syscall(LUCID_FUZZ_NR, g_buf.payload, g_buf.input_len);
	}

	return 0;
}
