/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "v2/n26-path.c"
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#c); return 1; } } while (0)
static int configure(const char *text)
{
    yaml_parser_t parser;
    yaml_document_t document;
    ogs_yaml_iter_t root;
    int result = OGS_ERROR;
    num_home_plmn = 0;
    if (!yaml_parser_initialize(&parser)) return OGS_ERROR;
    yaml_parser_set_input_string(&parser,(const unsigned char *)text,strlen(text));
    if (yaml_parser_load(&parser,&document)) {
        ogs_yaml_iter_init(&root,&document);
        if (ogs_yaml_iter_next(&root)) result = parse_home_plmn(&root);
        yaml_document_delete(&document);
    }
    yaml_parser_delete(&parser); return result;
}
int main(void)
{
    ogs_plmn_id_t result, saved;
    ogs_core_initialize();
    CHECK(configure("home_plmn:\n  - {mcc: '460', mnc: '88'}\n  - {mcc: '460', mnc: '99'}\n")==OGS_OK);
    CHECK(ogs_n26_home_plmn("460990000021309",&result)==OGS_OK);
    CHECK(ogs_plmn_id_mcc(&result)==460 && ogs_plmn_id_mnc(&result)==99 && ogs_plmn_id_mnc_len(&result)==2);
    CHECK(ogs_n26_home_plmn("460880000021309",&result)==OGS_OK && ogs_plmn_id_mnc(&result)==88);
    saved=result;
    CHECK(ogs_n26_home_plmn("001010000000001",&result)==OGS_ERROR && !memcmp(&result,&saved,sizeof(saved)));
    CHECK(configure("home_plmn:\n  - {mcc: '001', mnc: '001'}\n")==OGS_OK);
    CHECK(ogs_n26_home_plmn("001001000000001",&result)==OGS_OK && ogs_plmn_id_mnc_len(&result)==3);
    CHECK(configure("home_plmn:\n  - {mcc: '460', mnc: '99'}\n  - {mcc: '460', mnc: '990'}\n")==OGS_OK);
    saved=result;
    CHECK(ogs_n26_home_plmn("460990000021309",&result)==OGS_ERROR && !memcmp(&result,&saved,sizeof(saved)));
    ogs_n26_close(); CHECK(ogs_n26_home_plmn("460990000021309",&result)==OGS_ERROR);
    ogs_core_terminate(); puts("PASS N26 explicit HPLMN routing preserves 2/3-digit MNC and refuses ambiguous ownership");return 0;
}
