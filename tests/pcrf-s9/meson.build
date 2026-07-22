pcrf_s9_test = executable('pcrf-s9',
    sources : files('abts-main.c', 'ledger-test.c',
        '../../src/pcrf/pcrf-s9-session.c'),
    include_directories : [testinc, include_directories('../../src/pcrf')],
    dependencies : [libcore_dep])

test('pcrf-s9', pcrf_s9_test, suite : 'unit')
