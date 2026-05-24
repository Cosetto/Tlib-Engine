#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT
#endif

#define FRAME_SIZE 0x1000
#define FRAME_MASK 0x0FFF
#define INITIAL_FRAME_POS 0x0FEE
#define MIN_MATCH 3
#define MAX_MATCH 18
#define HASH_SIZE 65536
#define MAX_CHAIN 256

static unsigned hash3(const uint8_t *p) {
    return ((unsigned)p[0] * 251u + (unsigned)p[1] * 31u + (unsigned)p[2]) & (HASH_SIZE - 1);
}

static void insert_pos(const uint8_t *src, int src_len, int pos, int *head, int *prev) {
    unsigned h;
    if (pos + 2 >= src_len) {
        return;
    }
    h = hash3(src + pos);
    prev[pos] = head[h];
    head[h] = pos;
}

static int match_len(const uint8_t *frame, int frame_pos, int offset, const uint8_t *src, int src_pos, int max_count) {
    int count;
    for (count = 0; count < max_count; ++count) {
        int read_index = (offset + count) & FRAME_MASK;
        uint8_t value = frame[read_index];
        int written;

        for (written = count - 1; written >= 0; --written) {
            if (((frame_pos + written) & FRAME_MASK) == read_index) {
                value = src[src_pos + written];
                break;
            }
        }

        if (value != src[src_pos + count]) {
            break;
        }
    }
    return count;
}

EXPORT int lzss_compress(const uint8_t *src, int src_len, uint8_t *dst, int dst_cap) {
    uint8_t frame[FRAME_SIZE];
    int *head;
    int *prev;
    int src_pos = 0;
    int dst_pos = 0;
    int frame_pos = INITIAL_FRAME_POS;
    int i;

    if (!src || !dst || src_len < 0 || dst_cap <= 0) {
        return -1;
    }

    memset(frame, 0, sizeof(frame));
    head = (int *)malloc(sizeof(int) * HASH_SIZE);
    prev = (int *)malloc(sizeof(int) * (src_len > 0 ? src_len : 1));
    if (!head || !prev) {
        free(head);
        free(prev);
        return -2;
    }
    for (i = 0; i < HASH_SIZE; ++i) {
        head[i] = -1;
    }
    for (i = 0; i < src_len; ++i) {
        prev[i] = -1;
    }

    while (src_pos < src_len) {
        int control_pos;
        uint8_t control = 0;
        int bit;

        if (dst_pos >= dst_cap) {
            free(head);
            free(prev);
            return -3;
        }
        control_pos = dst_pos++;

        for (bit = 0; bit < 8 && src_pos < src_len; ++bit) {
            int best_offset = 0;
            int best_count = 0;
            int max_count = src_len - src_pos;

            if (max_count > MAX_MATCH) {
                max_count = MAX_MATCH;
            }

            if (max_count >= MIN_MATCH) {
                int candidate = head[hash3(src + src_pos)];
                int chain = 0;

                while (candidate >= 0 && chain++ < MAX_CHAIN) {
                    if (src_pos - candidate > FRAME_SIZE) {
                        break;
                    }
                    if (candidate < src_pos) {
                        int offset = (INITIAL_FRAME_POS + candidate) & FRAME_MASK;
                        int count = match_len(frame, frame_pos, offset, src, src_pos, max_count);
                        if (count > best_count) {
                            best_count = count;
                            best_offset = offset;
                            if (count == max_count) {
                                break;
                            }
                        }
                    }
                    candidate = prev[candidate];
                }

                if (
                    best_count < MIN_MATCH &&
                    src[src_pos] == 0 && src[src_pos + 1] == 0 && src[src_pos + 2] == 0
                ) {
                    best_offset = 0;
                    best_count = MIN_MATCH;
                }

                if (best_count >= MIN_MATCH) {
                    if (match_len(frame, frame_pos, best_offset, src, src_pos, best_count) != best_count) {
                        best_count = 0;
                    }
                }
            }

            if (best_count >= MIN_MATCH) {
                int n;
                if (dst_pos + 2 > dst_cap) {
                    free(head);
                    free(prev);
                    return -3;
                }
                dst[dst_pos++] = (uint8_t)(best_offset & 0xFF);
                dst[dst_pos++] = (uint8_t)(((best_offset >> 4) & 0xF0) | ((MAX_MATCH - best_count) & 0x0F));

                for (n = 0; n < best_count; ++n) {
                    uint8_t value = src[src_pos];
                    frame[frame_pos & FRAME_MASK] = value;
                    frame_pos++;
                    insert_pos(src, src_len, src_pos, head, prev);
                    src_pos++;
                }
            } else {
                uint8_t value = src[src_pos];
                if (dst_pos + 1 > dst_cap) {
                    free(head);
                    free(prev);
                    return -3;
                }
                control |= (uint8_t)(1u << bit);
                dst[dst_pos++] = value;
                frame[frame_pos & FRAME_MASK] = value;
                frame_pos++;
                insert_pos(src, src_len, src_pos, head, prev);
                src_pos++;
            }
        }

        dst[control_pos] = control;
    }

    free(head);
    free(prev);
    return dst_pos;
}
