#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Synthetic FreeRDP-like target for exercising the harness stages. */

typedef struct session {
    char *routing_token;
    unsigned int routing_token_len;
    char header[16];
} session_t;

typedef struct urb {
    char *output;
    unsigned int output_buffer_size;
} urb_t;

void store_routing_token(session_t *s, const char *input, unsigned int len) {
    s->routing_token_len = len;
    s->routing_token = malloc(len + 1);
    if (!s->routing_token) {
        return;
    }
    memcpy(s->routing_token, input, len);
    s->routing_token[len] = '\0';
}

void send_negotiation_request(session_t *s) {
    char *stream = malloc(64);
    if (!stream) {
        return;
    }
    memcpy(stream, s->header, s->routing_token_len);
    free(stream);
}

void complete_urb_error(urb_t *u, const char *src, unsigned int n) {
    /* Error path leaves the size set even though no data was copied. */
    u->output_buffer_size = n;
    (void)src;
}

void build_response(urb_t *u) {
    char *resp = malloc(64);
    if (!resp) {
        return;
    }
    memcpy(resp, u->output, u->output_buffer_size);
    free(resp);
}

void log_status(void) {
    char buf[16];
    strcpy(buf, "ok");
}

void handle_packet(session_t *s, urb_t *u, const char *input, unsigned int len, int which) {
    if (which == 0) {
        store_routing_token(s, input, len);
        send_negotiation_request(s);
    } else {
        complete_urb_error(u, input, len);
        build_response(u);
    }
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "token";
    session_t s;
    urb_t u;
    memset(&s, 0, sizeof(s));
    memset(&u, 0, sizeof(u));

    char *input = malloc(256);
    if (!input) {
        return 1;
    }
    memset(input, 'A', 256);
    u.output = calloc(1, 256);
    if (!u.output) {
        return 1;
    }

    log_status();
    if (strcmp(mode, "urb") == 0) {
        handle_packet(&s, &u, input, 200, 1);
    } else {
        handle_packet(&s, &u, input, 200, 0);
    }
    free(u.output);
    free(input);
    return 0;
}
