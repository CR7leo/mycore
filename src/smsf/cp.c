#include "cp.h"

void smsf_cp_error(smsf_transfer_t *out, uint8_t cause)
{
    out->cp[1] = 16;
    out->cp[2] = cause;
    out->len = 3;
}

static void decode_report(smsf_cp_message_t *msg, smsf_transfer_t *out)
{
    const uint8_t *rp = msg->rp;
    int len = msg->rp_len;
    int cause = 0, offset = 2;
    if (rp[0] != 2 && rp[0] != 4) {
        smsf_cp_error(out, 97);
        return;
    }
    if (rp[0] == 4) {
        if (len < 4 || (rp[2] != 1 && rp[2] != 2) || len < 3 + rp[2] ||
            !(cause = rp[3] & 127)) {
            smsf_cp_error(out, 96);
            return;
        }
        offset = 3 + rp[2];
    }
    if (len != offset &&
        (len < offset + 3 || rp[offset] != 65 || rp[offset + 1] != len - offset - 2)) {
        smsf_cp_error(out, 96);
        return;
    }
    msg->cause = cause;
    msg->action = SMSF_CP_DELIVERY_REPORT;
}

bool smsf_cp_decode(const uint8_t *cp, int len, smsf_cp_message_t *msg,
                    smsf_transfer_t *out)
{
    if (!cp || len < 2 || len > 258 || (cp[0] & 15) != 9 || ((cp[0] >> 4) & 7) == 7)
        return false;
    *msg = (smsf_cp_message_t){.tid = (cp[0] >> 4) & 7};
    out->cp[0] = cp[0] ^ 128;
    out->len = 0;
    if (cp[1] == 4 && len == 2) {
        if (!(cp[0] & 128)) msg->action = SMSF_CP_RELEASE_INGRESS;
        else
            msg->action = SMSF_CP_MT_ACK;
    } else if (cp[1] == 16 && len == 3) {
        /* CP-ERROR gives no evidence of a terminal RP outcome. */
    } else if (cp[1] != 1 || len < 5 || cp[2] != len - 3) {
        smsf_cp_error(out, 96);
    } else {
        msg->rp = cp + 3;
        msg->rp_len = len - 3;
        out->cp[1] = 4;
        out->len = 2;
        if (cp[0] & 128) decode_report(msg, out);
        else if (msg->rp[0] == 0 || msg->rp[0] == 6) msg->action = SMSF_CP_SUBMISSION;
        else smsf_cp_error(out, 97);
    }
    return true;
}
