idle_n26 = executable('n26-idle', sources: 'idle-test.c',
    c_args: testunit_core_cc_flags, dependencies: [libtestapp_dep, libcurl_dep])
test('n26-idle-ctnet', idle_n26, env: ['N26_TEST_DNN=ctnet'],
    is_parallel: false, suite: 'n26', timeout: 180)
test('n26-idle-ims', idle_n26, env: ['N26_TEST_DNN=ims'],
    is_parallel: false, suite: 'n26', timeout: 180)

test('n26-hr-ctnet', idle_n26, env: ['N26_TEST_DNN=ctnet', 'N26_TEST_HR=1'],
    is_parallel: false, suite: 'n26-hr', timeout: 180)
test('n26-hr-ims', idle_n26, env: ['N26_TEST_DNN=ims', 'N26_TEST_HR=1'],
    is_parallel: false, suite: 'n26-hr', timeout: 180)

test('n26-hr-dual', idle_n26, env: ['N26_TEST_DNN=ctnet', 'N26_TEST_HR=1', 'N26_TEST_DUAL=1'],
    is_parallel: false, suite: 'n26-hr', timeout: 180)

test('n26-mod-reject-native', idle_n26,
    env: ['N26_TEST_DUAL=1', 'N26_TEST_MOD_REJECT=1'],
    is_parallel: false, suite: 'n26-mod-reject', timeout: 180)
test('n26-mod-reject-hr', idle_n26,
    env: ['N26_TEST_HR=1', 'N26_TEST_DUAL=1', 'N26_TEST_MOD_REJECT=1'],
    is_parallel: false, suite: 'n26-mod-reject', timeout: 180)

test('n26-business-native', idle_n26,
    env: ['N26_TEST_DUAL=1', 'N26_TEST_MOD_REJECT=1', 'N26_TEST_BUSINESS=1'],
    is_parallel: false, suite: 'n26-business', timeout: 180)
test('n26-business-hr', idle_n26,
    env: ['N26_TEST_HR=1', 'N26_TEST_DUAL=1', 'N26_TEST_MOD_REJECT=1', 'N26_TEST_BUSINESS=1'],
    is_parallel: false, suite: 'n26-business', timeout: 180)

smf_modification = executable('smf-modification-test',
    sources: 'smf-modification-test.c',
    include_directories: include_directories('../../src/smf'),
    dependencies: libsmf_dep)
test('smf-modification-validation', smf_modification,
    is_parallel: false, suite: 'n26-business-unit', timeout: 30)

policy_access = executable('policy-access-test', sources: 'policy-access-test.c',
    include_directories: include_directories('../../src/smf'),
    dependencies: libsmf_dep)
test('smf-policy-access', policy_access,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

policy_release_retention = executable('policy-release-retention-test',
    sources: 'policy-release-retention-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep)
test('smf-policy-release-retention', policy_release_retention,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

home_gpsi = executable('home-gpsi-test', sources: 'home-gpsi-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep)
test('smf-home-gpsi', home_gpsi,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

n7_response_injector = shared_library('n7-response-injector',
    sources: 'n7-response-injector.c', dependencies: libsbi_dep,
    link_args: ['-ldl'], install: false)

amf_release_injector = shared_library('amf-release-injector',
    sources: 'amf-release-injector.c', dependencies: libsbi_dep,
    link_args: ['-ldl'], install: false)

operation_retention = executable('operation-retention-test', sources: 'operation-retention-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep)
test('smf-operation-retention', operation_retention,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

downlink_activation = executable('downlink-activation-test', sources: 'downlink-activation-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep)
test('smf-downlink-activation', downlink_activation,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

amf_access_ownership = executable('amf-access-ownership-test', sources: 'amf-access-ownership-test.c',
    include_directories: include_directories('../../src/amf'), dependencies: libamf_dep)
test('amf-access-ownership', amf_access_ownership,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

amf_import_timeout = executable('amf-import-timeout-test', sources: 'amf-import-timeout-test.c',
    include_directories: include_directories('../../src/amf'), dependencies: libamf_dep)
test('amf-import-timeout', amf_import_timeout,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

amf_release_evidence = executable('amf-release-evidence-test', sources: 'amf-release-evidence-test.c',
    include_directories: include_directories('../../src/amf'), dependencies: libamf_dep)
test('amf-release-evidence', amf_release_evidence,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

qos_activation_snapshot = executable('qos-activation-snapshot-test', sources: 'qos-activation-snapshot-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep)
test('smf-qos-activation-snapshot', qos_activation_snapshot,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

amf_queue_rejection = executable('amf-queue-rejection-test', sources: 'amf-queue-rejection-test.c',
    include_directories: include_directories('../../src/amf'), dependencies: libamf_dep,
    link_args: ['-Wl,--wrap=amf_sess_sbi_discover_and_send'])
test('amf-queue-rejection', amf_queue_rejection,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

n26_multibearer_snapshot = executable('n26-multibearer-snapshot-test',
    sources: 'n26-multibearer-snapshot-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep)
test('n26-multibearer-snapshot', n26_multibearer_snapshot,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

mme_forward_relocation = executable('mme-forward-relocation-test',
    sources: 'mme-forward-relocation-test.c',
    include_directories: include_directories('../../src/mme'), dependencies: libmme_dep)
test('mme-forward-relocation', mme_forward_relocation,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

mme_handover_owner = executable('mme-handover-owner-test',
    sources: 'mme-handover-owner-test.c',
    include_directories: include_directories('../../src/mme'), dependencies: libmme_dep)
test('mme-handover-owner', mme_handover_owner,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

mme_source_cleanup = executable('mme-source-cleanup-test',
    sources: 'mme-source-cleanup-test.c',
    include_directories: include_directories('../../src/mme'), dependencies: libmme_dep,
    link_args: [
        '-Wl,--wrap=mme_ue_find_by_id', '-Wl,--wrap=enb_ue_find_by_id',
        '-Wl,--wrap=sgw_ue_find_by_id', '-Wl,--wrap=mme_sess_find_by_id',
        '-Wl,--wrap=mme_default_bearer_in_sess',
        '-Wl,--wrap=ogs_gtp_xact_update_tx', '-Wl,--wrap=ogs_gtp_xact_commit',
        '-Wl,--wrap=mme_gtp_send_delete_session_request',
        '-Wl,--wrap=s1ap_send_ue_context_release_command',
        '-Wl,--wrap=mme_ue_remove', '-Wl,--wrap=enb_ue_remove'])
test('mme-source-cleanup', mme_source_cleanup,
    is_parallel: false, suite: 'n26-source-cleanup-unit', timeout: 30)

sgwc_scope_delete = executable('sgwc-scope-delete-test',sources: 'sgwc-scope-delete-test.c',
    include_directories: include_directories('../../src/sgwc'),dependencies: libsgwc_dep,
    link_args: ['-Wl,--wrap=sgwc_ue_find_by_id','-Wl,--wrap=ogs_gtp_xact_find_by_id',
        '-Wl,--wrap=ogs_pfcp_xact_commit','-Wl,--wrap=ogs_gtp_xact_update_tx',
        '-Wl,--wrap=ogs_gtp_xact_commit','-Wl,--wrap=ogs_gtp_send_error_message',
        '-Wl,--wrap=sgwc_sess_remove'])
test('sgwc-scope-delete',sgwc_scope_delete,
    is_parallel: false,suite: 'n26-sgwc-scope-delete-unit',timeout: 30)

n26_home_plmn = executable('n26-home-plmn-test',
    sources: 'n26-home-plmn-test.c', dependencies: libgtp_dep)
test('n26-home-plmn', n26_home_plmn,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

# Requires the explicitly supplied capture-derived input and config. This
# component replay never counts as successful target handover preparation.
amf_target_input = executable('amf-target-input-test',
    sources: 'amf-target-input-test.c',
    include_directories: include_directories('../../src/amf'), dependencies: libamf_dep)

n26_mapping_plan = executable('n26-mapping-plan-test',
    sources: 'n26-mapping-plan-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep)
test('n26-mapping-plan', n26_mapping_plan,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

amf_nr_forward_input = executable('amf-nr-forward-input-test',
    sources: 'amf-nr-forward-input-test.c',
    include_directories: include_directories('../../src/amf'), dependencies: libamf_dep)

n26_plane = executable('n26-plane-test', sources: 'n26-plane-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep)
test('n26-plane', n26_plane,
    is_parallel: false, suite: 'n26-policy-unit', timeout: 30)

# Explicit local transport models; not live Nsmf/UPF/call acceptance.
n26_native_coordinator = executable('n26-native-coordinator-test',
    sources: 'n26-native-coordinator-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep,
    link_args: [
        '-Wl,--wrap=smf_sess_find_by_id',
        '-Wl,--wrap=smf_sess_find_by_sm_context_ref',
        '-Wl,--wrap=smf_ue_find_by_id',
        '-Wl,--wrap=ogs_sbi_id_from_stream',
        '-Wl,--wrap=ogs_sbi_stream_find_by_id',
        '-Wl,--wrap=ogs_sbi_server_from_stream',
        '-Wl,--wrap=ogs_sbi_server_uri',
        '-Wl,--wrap=ogs_sbi_build_response',
        '-Wl,--wrap=ogs_sbi_server_send_response',
        '-Wl,--wrap=ogs_sbi_send_response',
        '-Wl,--wrap=ogs_sbi_server_send_error',
        '-Wl,--wrap=smf_sbi_send_sm_context_updated_data',
        '-Wl,--wrap=smf_policy_start_access_update',
        '-Wl,--wrap=smf_n26_set_visited_uri',
        '-Wl,--wrap=smf_nudm_sdm_handle_subscription',
        '-Wl,--wrap=smf_sbi_discover_and_send',
        '-Wl,--wrap=ogs_gtp_xact_find_by_id',
        '-Wl,--wrap=ogs_gtp_xact_update_tx',
        '-Wl,--wrap=ogs_gtp_xact_commit',
        '-Wl,--wrap=ogs_gtp_send_error_message',
        '-Wl,--wrap=ogs_pfcp_xact_local_create',
        '-Wl,--wrap=ogs_pfcp_xact_update_tx',
        '-Wl,--wrap=ogs_pfcp_xact_commit'])
test('n26-native-coordinator', n26_native_coordinator,
    is_parallel: false, suite: 'n26-coordinator-unit', timeout: 30)
test('n26-home-preparation', n26_native_coordinator, args: ['--home'],
    is_parallel: false, suite: 'n26-home-preparation-unit', timeout: 30)
n26_s8_resources = executable('n26-s8-resources-test', sources: 'n26-s8-resources-test.c',
    include_directories: include_directories('../../src/smf'), dependencies: libsmf_dep,
    link_args: ['-Wl,--wrap=smf_self','-Wl,--wrap=smf_n26_prepare',
        '-Wl,--wrap=ogs_pfcp_pdr_add','-Wl,--wrap=ogs_pfcp_pdr_remove'])
test('n26-s8-resources', n26_s8_resources, is_parallel: false, suite: 'n26-s8-resources-unit', timeout: 30)

udm_smf_put_context = executable('udm-smf-put-context-test',sources: 'udm-smf-put-context-test.c',
    include_directories: include_directories('../../src/udm'),dependencies: libsbi_dep)
test('udm-smf-put-context',udm_smf_put_context,
    is_parallel: false,suite: 'n26-uecm-unit',timeout: 30)

amf_target_plan = executable('amf-target-plan-test',sources: 'amf-target-plan-test.c',
    include_directories: include_directories('../../src/amf'),dependencies: libamf_dep)
test('amf-target-plan',amf_target_plan,
    is_parallel: false,suite: 'n26-amf-target-plan-unit',timeout: 30)

amf_target_context = executable('amf-target-context-test',sources: 'amf-target-context-test.c',
    include_directories: include_directories('../../src/amf'),dependencies: libamf_dep,
    link_args: ['-Wl,--wrap=ngap_send_to_ran_ue'])
test('amf-target-context',amf_target_context,
    args: [meson.current_source_dir() / 'amf-target-context.yaml'],
    is_parallel: false,suite: 'n26-amf-target-context-unit',timeout: 30)

test('amf-mapped-normal',amf_target_context,
    args: [meson.current_source_dir() / 'amf-target-context.yaml'],
    env: ['N26_TEST_MAPPED_NORMAL=1'],
    is_parallel: false,suite: 'n26-amf-mapped-normal-unit',timeout: 30)

amf_target_ingress = executable('amf-target-ingress-test',sources: 'amf-target-ingress-test.c',
    include_directories: include_directories('../../src/amf'),dependencies: libamf_dep,
    link_args: ['-Wl,--wrap=ogs_n26_home_plmn','-Wl,--wrap=ogs_sbi_discover_and_send',
        '-Wl,--wrap=ogs_gtp_xact_find_by_id','-Wl,--wrap=ogs_gtp_xact_update_tx','-Wl,--wrap=ogs_gtp_xact_commit',
        '-Wl,--wrap=ogs_sbi_send_request_to_client','-Wl,--wrap=ngap_send_to_ran_ue',
        '-Wl,--wrap=ogs_n26_peer','-Wl,--wrap=ogs_n26_address','-Wl,--wrap=ogs_gtp_xact_local_create',
        '-Wl,--wrap=ngap_send_handover_preparation_failure',
        '-Wl,--wrap=ngap_send_ran_ue_context_release_command'])
test('amf-target-ingress',amf_target_ingress,
    args: [meson.current_source_dir() / 'amf-target-context.yaml'],
    is_parallel: false,suite: 'n26-amf-target-ingress-unit',timeout: 30)

test('amf-target-coordinator',amf_target_ingress,
    args: [meson.current_source_dir() / 'amf-target-context.yaml'],
    env: ['N26_TEST_TARGET_COORDINATOR=1'],
    is_parallel: false,suite: 'n26-amf-target-coordinator-unit',timeout: 30)

mme_target_plan = executable('mme-target-plan-test',sources: 'mme-target-plan-test.c',
    include_directories: include_directories('../../src/mme'),dependencies: libmme_dep,
    link_args: ['-Wl,--wrap=ogs_n26_home_plmn','-Wl,--wrap=ogs_gtp_xact_update_tx','-Wl,--wrap=ogs_gtp_xact_commit'])
test('mme-target-plan',mme_target_plan,is_parallel: false,suite: 'n26-mme-target-plan-unit',timeout: 30)
test('amf-nr-source-coordinator',amf_target_ingress,
    args: [meson.current_source_dir() / 'amf-target-context.yaml'],env: ['N26_TEST_NR_SOURCE_COORDINATOR=1'],
    is_parallel: false,suite: 'n26-amf-nr-source-unit',timeout: 30)
nr_gbr_mapped = executable('nr-gbr-mapped-test',sources: 'nr-gbr-mapped-test.c',
    include_directories: include_directories('../../src/smf'),dependencies: libsmf_dep,
    link_args: ['-Wl,--wrap=smf_ue_find_by_id','-Wl,--wrap=smf_sess_find_by_id'])
test('nr-gbr-mapped',nr_gbr_mapped,is_parallel: false,suite: 'n26-nr-gbr-mapped-unit',timeout: 30)
sgwc_n26_preparation = executable('sgwc-n26-preparation-test',sources: 'sgwc-n26-preparation-test.c',
    include_directories: include_directories('../../src/sgwc'),dependencies: libsgwc_dep)
test('sgwc-n26-preparation',sgwc_n26_preparation,is_parallel: false,suite: 'n26-sgwc-preparation-unit',timeout: 30)
mme_target_rollback = executable('mme-target-rollback-test',sources: 'mme-target-rollback-test.c',
    include_directories: include_directories('../../src/mme'),dependencies: libmme_dep,
    link_args: ['-Wl,--wrap=mme_ue_find_by_id','-Wl,--wrap=enb_ue_find_by_id','-Wl,--wrap=sgw_ue_find_by_id',
        '-Wl,--wrap=mme_sess_find_by_id','-Wl,--wrap=mme_ue_remove','-Wl,--wrap=enb_ue_remove','-Wl,--wrap=mme_sess_remove',
        '-Wl,--wrap=mme_s6a_send_pur','-Wl,--wrap=mme_gtp_send_delete_session_request','-Wl,--wrap=ogs_gtp_xact_find_by_id',
        '-Wl,--wrap=ogs_gtp_xact_local_create','-Wl,--wrap=ogs_n26_peer',
        '-Wl,--wrap=mme_ue_new_guti',
        '-Wl,--wrap=ogs_gtp_xact_update_tx','-Wl,--wrap=ogs_gtp_xact_commit'])
test('mme-target-rollback',mme_target_rollback,is_parallel: false,suite: 'n26-mme-target-rollback-unit',timeout: 30)

test('n26-context-loss-native', idle_n26,
    env: ['N26_TEST_DUAL=1', 'N26_TEST_CONTEXT_LOSS=1'],
    is_parallel: false, suite: 'n26-context-loss', timeout: 180)
test('n26-context-loss-hr', idle_n26,
    env: ['N26_TEST_HR=1', 'N26_TEST_DUAL=1', 'N26_TEST_CONTEXT_LOSS=1'],
    is_parallel: false, suite: 'n26-context-loss', timeout: 180)
