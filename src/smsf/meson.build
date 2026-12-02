smsf_storage_sources = files('registration-intent.c', 'mongo-store.c', 'mongo-uplink.c', 'mongo-delivery.c', 'store-worker.c', 'cp.c')
executable('open5gs-smsfd',
    sources: ['../main.c', 'app.c', 'service.c', 'ingress.c', 'peer.c', 'amf-endpoint.c', 'mt-forward.c', 'centre-client.c', 'centre-mo.c', 'centre-attempt.c'] + smsf_storage_sources,
    c_args: '-DDEFAULT_CONFIG_FILENAME="@0@/smsf.json"'.format(open5gs_sysconfdir),
    dependencies: [libsbi_dep, libcurl_dep, libmongoc_dep, dependency('threads')],
    include_directories: srcinc,
    install_rpath: libdir,
    install: true)
install_data('46088.json', install_dir: open5gs_sysconfdir, rename: 'smsf.json')
