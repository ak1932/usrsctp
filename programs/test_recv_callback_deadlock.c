/*
 * Copyright (C) 2026 Espressif Systems (Shanghai) Co., Ltd.
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.	IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Passes the second message of an association to usrsctp_conninput() on
 * thread B while the receive callback of the first message runs on thread A.
 *
 * The callback must not hold usrsctp locks: thread B takes the TCB lock and
 * then the endpoint's read lock to queue its message. When the callback ran
 * with the read lock held, thread B waited for it, and thread A then waited
 * for the TCB lock held by thread B.
 *
 * The first callback waits until thread B's usrsctp_conninput() returned.
 * Both messages must then be delivered, in order, and their callbacks must
 * not run at the same time. The program exits with 0 when they are, and
 * with 1 otherwise.
 */

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <usrsctp.h>

#define PORT 5001
#define TIMEOUT_SECONDS 5

struct packet {
	struct packet *next;
	size_t length;
	char data[];
};

/* Addresses of the two endpoints; only their addresses are used. */
static int client_addr, server_addr;

static pthread_mutex_t queue_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Packets to the server and to the client */
static struct packet *to_server, *to_client;

static pthread_mutex_t state_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t state_cond = PTHREAD_COND_INITIALIZER;
static int in_first_callback, a_done, b_done, b_returned_in_callback;
static int messages, callbacks_running, max_callbacks_running;
static char order[2];

static void
push(struct packet **queue, const void *buf, size_t length)
{
	struct packet *p, **last;

	if ((p = malloc(sizeof(struct packet) + length)) == NULL) {
		perror("malloc");
		exit(EXIT_FAILURE);
	}
	p->next = NULL;
	p->length = length;
	memcpy(p->data, buf, length);
	pthread_mutex_lock(&queue_mutex);
	for (last = queue; *last != NULL; last = &(*last)->next);
	*last = p;
	pthread_mutex_unlock(&queue_mutex);
}

static struct packet *
pop(struct packet **queue)
{
	struct packet *p;

	pthread_mutex_lock(&queue_mutex);
	if ((p = *queue) != NULL) {
		*queue = p->next;
	}
	pthread_mutex_unlock(&queue_mutex);
	return (p);
}

static int
conn_output(void *addr, void *buf, size_t length, uint8_t tos, uint8_t set_df)
{
	(void)tos;
	(void)set_df;
	/* addr is the address the packet is sent to, as given to usrsctp_connect() */
	push(addr == &client_addr ? &to_server : &to_client, buf, length);
	return (0);
}

static void
deliver(struct packet *p, void *addr)
{
	usrsctp_conninput(addr, p->data, p->length, 0);
	free(p);
}

/* Delivers queued packets in both directions until there are none. */
static void
pump(void)
{
	struct packet *p;
	int delivered;

	do {
		delivered = 0;
		while ((p = pop(&to_server)) != NULL) {
			deliver(p, &server_addr);
			delivered = 1;
		}
		while ((p = pop(&to_client)) != NULL) {
			deliver(p, &client_addr);
			delivered = 1;
		}
	} while (delivered);
}

static int
receive_cb(struct socket *sock, union sctp_sockstore addr, void *data,
           size_t datalen, struct sctp_rcvinfo rcv, int flags, void *ulp_info)
{
	struct timespec deadline;
	int first, rc;

	(void)sock;
	(void)addr;
	(void)rcv;
	(void)ulp_info;
	if ((data == NULL) || (flags & MSG_NOTIFICATION) || (datalen == 0)) {
		free(data);
		return (1);
	}
	pthread_mutex_lock(&state_mutex);
	if (++callbacks_running > max_callbacks_running) {
		max_callbacks_running = callbacks_running;
	}
	if (messages < (int)sizeof(order)) {
		order[messages] = ((char *)data)[0];
	}
	first = (messages++ == 0);
	free(data);
	if (first) {
		/* Wait until thread B's usrsctp_conninput() returned. */
		in_first_callback = 1;
		pthread_cond_broadcast(&state_cond);
		clock_gettime(CLOCK_REALTIME, &deadline);
		deadline.tv_sec += TIMEOUT_SECONDS;
		rc = 0;
		while (!b_done && (rc != ETIMEDOUT)) {
			rc = pthread_cond_timedwait(&state_cond, &state_mutex, &deadline);
		}
		b_returned_in_callback = b_done;
	}
	callbacks_running--;
	pthread_mutex_unlock(&state_mutex);
	return (1);
}

static void *
thread_a(void *arg)
{
	deliver(arg, &server_addr);
	pthread_mutex_lock(&state_mutex);
	a_done = 1;
	pthread_cond_broadcast(&state_cond);
	pthread_mutex_unlock(&state_mutex);
	return (NULL);
}

static void *
thread_b(void *arg)
{
	pthread_mutex_lock(&state_mutex);
	while (!in_first_callback) {
		pthread_cond_wait(&state_cond, &state_mutex);
	}
	pthread_mutex_unlock(&state_mutex);
	deliver(arg, &server_addr);
	pthread_mutex_lock(&state_mutex);
	b_done = 1;
	pthread_cond_broadcast(&state_cond);
	pthread_mutex_unlock(&state_mutex);
	return (NULL);
}

static struct socket *
create_socket(int *addr, int listening)
{
	struct socket *s;
	struct sockaddr_conn sconn;
	const int on = 1;

	if ((s = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, receive_cb, NULL, 0, NULL)) == NULL) {
		perror("usrsctp_socket");
		exit(EXIT_FAILURE);
	}
	if (usrsctp_set_non_blocking(s, 1) < 0) {
		perror("usrsctp_set_non_blocking");
		exit(EXIT_FAILURE);
	}
	if (usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_NODELAY, &on, sizeof(on)) < 0) {
		perror("usrsctp_setsockopt SCTP_NODELAY");
		exit(EXIT_FAILURE);
	}
	memset(&sconn, 0, sizeof(struct sockaddr_conn));
	sconn.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	sconn.sconn_len = sizeof(struct sockaddr_conn);
#endif
	sconn.sconn_port = htons(PORT);
	sconn.sconn_addr = addr;
	if (usrsctp_bind(s, (struct sockaddr *)&sconn, sizeof(struct sockaddr_conn)) < 0) {
		perror("usrsctp_bind");
		exit(EXIT_FAILURE);
	}
	if (listening && usrsctp_listen(s, 1) < 0) {
		perror("usrsctp_listen");
		exit(EXIT_FAILURE);
	}
	return (s);
}

int
main(void)
{
	struct socket *s_c, *s_l, *s_s;
	struct sockaddr_conn sconn;
	struct packet *p1, *p2;
	struct timespec deadline;
	pthread_t tid_a, tid_b;
	int rc, done, ok;

	usrsctp_init_nothreads(0, conn_output, NULL);
	usrsctp_sysctl_set_sctp_ecn_enable(0);
	usrsctp_register_address(&client_addr);
	usrsctp_register_address(&server_addr);

	s_c = create_socket(&client_addr, 0);
	s_l = create_socket(&server_addr, 1);
	memset(&sconn, 0, sizeof(struct sockaddr_conn));
	sconn.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
	sconn.sconn_len = sizeof(struct sockaddr_conn);
#endif
	sconn.sconn_port = htons(PORT);
	sconn.sconn_addr = &client_addr;
	if ((usrsctp_connect(s_c, (struct sockaddr *)&sconn, sizeof(struct sockaddr_conn)) < 0) &&
	    (errno != EINPROGRESS)) {
		perror("usrsctp_connect");
		exit(EXIT_FAILURE);
	}
	pump();
	if ((s_s = usrsctp_accept(s_l, NULL, NULL)) == NULL) {
		perror("usrsctp_accept");
		exit(EXIT_FAILURE);
	}

	/* Two messages, one DATA chunk each, held back for the two threads */
	if ((usrsctp_sendv(s_c, "1", 1, NULL, 0, NULL, 0, SCTP_SENDV_NOINFO, 0) < 0) ||
	    (usrsctp_sendv(s_c, "2", 1, NULL, 0, NULL, 0, SCTP_SENDV_NOINFO, 0) < 0)) {
		perror("usrsctp_sendv");
		exit(EXIT_FAILURE);
	}
	p1 = pop(&to_server);
	p2 = pop(&to_server);
	if ((p1 == NULL) || (p2 == NULL) || (to_server != NULL)) {
		fprintf(stderr, "Expected two packets to the server\n");
		exit(EXIT_FAILURE);
	}
	if (((rc = pthread_create(&tid_a, NULL, thread_a, p1)) != 0) ||
	    ((rc = pthread_create(&tid_b, NULL, thread_b, p2)) != 0)) {
		fprintf(stderr, "pthread_create: %s\n", strerror(rc));
		exit(EXIT_FAILURE);
	}

	/* Twice the callback's wait, so that a waiting callback times out first */
	clock_gettime(CLOCK_REALTIME, &deadline);
	deadline.tv_sec += 2 * TIMEOUT_SECONDS;
	pthread_mutex_lock(&state_mutex);
	rc = 0;
	while (!(a_done && b_done) && (rc != ETIMEDOUT)) {
		rc = pthread_cond_timedwait(&state_cond, &state_mutex, &deadline);
	}
	done = a_done && b_done;
	pthread_mutex_unlock(&state_mutex);
	if (!done) {
		/* The threads are stuck in usrsctp, so do not clean up */
		printf("Deadlock: usrsctp_conninput() did not return on thread %s\n",
		       a_done ? "B" : (b_done ? "A" : "A and B"));
		return (1);
	}
	pthread_join(tid_a, NULL);
	pthread_join(tid_b, NULL);
	ok = (messages == 2) && (order[0] == '1') && (order[1] == '2') &&
	     (max_callbacks_running == 1) && b_returned_in_callback;
	printf("%s: %d of 2 messages, order %.2s, %d callbacks at a time, the second packet was %s\n",
	       ok ? "Passed" : "Failed", messages, order, max_callbacks_running,
	       b_returned_in_callback ? "passed in during the first callback" : "blocked until it returned");

	pump();
	usrsctp_close(s_c);
	usrsctp_close(s_s);
	usrsctp_close(s_l);
	pump();
	usrsctp_deregister_address(&client_addr);
	usrsctp_deregister_address(&server_addr);
	while (usrsctp_finish() != 0) {
		pump();
		usrsctp_handle_timers(100);
	}
	return (ok ? 0 : 1);
}
