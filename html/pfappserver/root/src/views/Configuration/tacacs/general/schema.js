import i18n from '@/utils/locale'
import yup from '@/utils/yup'

export const schema = () => yup.object({
  port: yup.string().nullable().label(i18n.t('Port'))
    .minAsInt(1, i18n.t('Invalid port.'))
    .maxAsInt(65535, i18n.t('Invalid port.')),
  tls_port: yup.string().nullable().label(i18n.t('Port'))
    .minAsInt(1, i18n.t('Invalid port.'))
    .maxAsInt(65535, i18n.t('Invalid port.')),
  tls_cert: yup.string().nullable().label(i18n.t('Certificate')),
  tls_key: yup.string().nullable().label(i18n.t('Key')),
  tls_client_ca: yup.string().nullable().label(i18n.t('Certificate')),
  authorization_cache_ttl: yup.string().nullable().label(i18n.t('TTL'))
    .minAsInt(0, i18n.t('Minimum 0.')),
  login_timeout: yup.string().nullable().label(i18n.t('Timeout'))
    .minAsInt(1, i18n.t('Minimum 1.')),
  idle_timeout: yup.string().nullable().label(i18n.t('Timeout'))
    .minAsInt(1, i18n.t('Minimum 1.')),
  syslog_server: yup.string().nullable().label(i18n.t('Server')),
  syslog_protocol: yup.string().nullable().label(i18n.t('Protocol'))
})

export default schema
