/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Exercise the real N7 response handler; stop at its N4 dispatch boundary. */
#include "policy.h"
#include "n26.h"
static bool dispatched;
static bool accepted;
static void test_policy_updated(smf_sess_t *sess, bool success)
{
    dispatched = true;
    accepted = success;
}
#define smf_n26_policy_updated test_policy_updated
#include "policy.c"
#undef smf_n26_policy_updated

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #condition); return 1; } } while (0)

static int reject_without_mutation(const char *body, int status)
{
    smf_sess_t sess = {0};
    ogs_sbi_message_t message = {0};
    cJSON *json = body ? cJSON_Parse(body) : NULL;
    sess.session.ambr.uplink = 1000000;
    sess.session.ambr.downlink = 2000000;
    sess.session.qos.index = 9;
    sess.session.qos.arp.priority_level = 8;
    sess.policy_access_pending = sess.n26_switching = true;
    dispatched = accepted = false;
    message.res_status = status;
    if (json) message.SmPolicyDecision = OpenAPI_sm_policy_decision_parseFromJSON(json);
    CHECK(smf_policy_handle_response(&sess, SMF_POLICY_ACCESS_UPDATE, &message));
    CHECK(dispatched && !accepted);
    CHECK(sess.session.ambr.uplink == 1000000 && sess.session.ambr.downlink == 2000000);
    CHECK(sess.session.qos.index == 9 && sess.session.qos.arp.priority_level == 8);
    CHECK(sess.n26_switching && !sess.policy_access_pending);
    /* A duplicate/late transport response cannot execute another operation. */
    dispatched = false;
    CHECK(smf_policy_handle_response(&sess, SMF_POLICY_ACCESS_UPDATE, &message));
    CHECK(!dispatched && sess.n26_switching);
    OpenAPI_sm_policy_decision_free(message.SmPolicyDecision);
    cJSON_Delete(json);
    return 0;
}

int main(void)
{
    smf_sess_t sess = {0};
    ogs_sbi_message_t message = {0};
    cJSON *json;
    ogs_core_initialize();
    ogs_log_install_domain(&__smf_log_domain, "smf", OGS_LOG_WARN);
    sess.session.ambr.uplink = sess.session.ambr.downlink = 1000000;
    sess.session.qos.index = 9;
    sess.session.qos.arp.priority_level = 8;
    sess.policy_access_pending = sess.n26_switching = true;
    json = cJSON_Parse("{\"sessRules\":{\"1\":{\"sessRuleId\":\"1\","
        "\"authSessAmbr\":{\"uplink\":\"384 Kbps\",\"downlink\":\"768 Kbps\"},"
        "\"authDefQos\":{\"5qi\":5,\"arp\":{\"priorityLevel\":1,"
        "\"preemptCap\":\"NOT_PREEMPT\",\"preemptVuln\":\"PREEMPTABLE\"}}}}}");
    message.SmPolicyDecision = OpenAPI_sm_policy_decision_parseFromJSON(json);
    CHECK(message.SmPolicyDecision);
    message.res_status = 200;
    CHECK(smf_policy_handle_response(&sess, SMF_POLICY_ACCESS_UPDATE, &message));
    CHECK(dispatched && accepted);
    CHECK(sess.session.ambr.uplink == 384000 && sess.session.ambr.downlink == 768000);
    CHECK(sess.session.qos.index == 5 && sess.session.qos.arp.priority_level == 1);
    CHECK(sess.n26_switching); /* N7 success cannot release the N4 operation gate. */
    OpenAPI_sm_policy_decision_free(message.SmPolicyDecision);
    cJSON_Delete(json);
    CHECK(!reject_without_mutation(NULL, 200));
    CHECK(!reject_without_mutation("{}", 504));
    CHECK(!reject_without_mutation("{\"pccRules\":{\"voice\":null}}", 200));
    CHECK(!reject_without_mutation("{\"sessRules\":{\"1\":{\"sessRuleId\":\"1\","
        "\"authSessAmbr\":{\"uplink\":\"384 Kbps\",\"downlink\":\"768 garbage\"}}}}", 200));
    CHECK(!reject_without_mutation("{\"sessRules\":{\"1\":{\"sessRuleId\":\"1\","
        "\"authSessAmbr\":{\"uplink\":\"384 Kbps\",\"downlink\":\"768 Kbps\"},"
        "\"authDefQos\":{\"5qi\":5,\"arp\":{\"priorityLevel\":16,"
        "\"preemptCap\":\"NOT_PREEMPT\",\"preemptVuln\":\"PREEMPTABLE\"}}}}}", 200));
    CHECK(!reject_without_mutation("{\"sessRules\":{\"1\":null}}", 200));
    CHECK(!reject_without_mutation("{\"sessRules\":{\"2\":{\"sessRuleId\":\"2\"}}}", 200));
    CHECK(!reject_without_mutation("{\"sessRules\":{\"1\":{\"sessRuleId\":\"1\","
        "\"authDefQos\":{\"5qi\":1}}}}", 200));
    {
        uint64_t value = 123;
        CHECK(access_bitrate("0.5 Kbps", &value) && value == 500);
        CHECK(!access_bitrate("NaN Mbps", &value));
        CHECK(!access_bitrate("-1 Kbps", &value));
        CHECK(!access_bitrate("1e3 Kbps", &value));
        CHECK(!access_bitrate("0 bps", &value));
        CHECK(!access_bitrate("4001 Gbps", &value));
        CHECK(!access_bitrate("1 Kbps trailing", &value));
    }
    ogs_core_terminate();
    fprintf(stderr, "PASS N7 access decision applied before N4 dispatch; gate retained\n");
    return 0;
}
