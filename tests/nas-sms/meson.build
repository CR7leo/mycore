executable('nas-sms-radio', 'radio.c',
    c_args: testunit_core_cc_flags, dependencies: libtest5gc_dep)
executable('nas-sms-cx-profile', 'cx-profile.c',
    include_directories: srcinc, dependencies: libhss_dep)
smsf_store_test = executable('smsf-store-test', ['mongo-store-test.c'] + smsf_storage_sources,
    include_directories: include_directories('../../src/smsf'),
    dependencies: [libmongoc_dep, dependency('threads')])
test('smsf-mongo-store', smsf_store_test)

executable('smsf-centre-ledger', 'centre-ledger.c', dependencies: libmongoc_dep)
