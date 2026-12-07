<template>
  <base-form
    :form="form"
    :meta="meta"
    :schema="schema"
    :isLoading="isLoading"
  >
    <b-form-group label-cols="3">
      <div class="alert alert-warning mb-0">
        <strong>{{ $i18n.t('Note:') }}</strong>
        {{ $i18n.t('The pftacacs service must be restarted for changes to these settings to take effect.') }}
      </div>
    </b-form-group>

    <form-group-port namespace="port"
                     :column-label="$i18n.t('Port')"
    />

    <form-group-tls namespace="tls"
                    :column-label="$i18n.t('TACACS+ over TLS')"
                    enabled-value="enabled"
                    disabled-value="disabled"
    />

    <form-group-tls-port namespace="tls_port"
                         :column-label="$i18n.t('TLS port')"
    />

    <form-group-tls-cert namespace="tls_cert"
                         :column-label="$i18n.t('TLS certificate')"
                         :text="$i18n.t('Path to the certificate file.')"
    />

    <form-group-tls-key namespace="tls_key"
                        :column-label="$i18n.t('TLS private key')"
                        :text="$i18n.t('Path to the private key file.')"
    />

    <form-group-tls-client-ca namespace="tls_client_ca"
                              :column-label="$i18n.t('Client certificate CA')"
                              :text="$i18n.t('When set, devices connecting over TLS must present a certificate signed by this CA.')"
    />

    <form-group-authorization-cache-ttl namespace="authorization_cache_ttl"
                                        :column-label="$i18n.t('Authorization cache TTL')"
                                        :text="$i18n.t('In seconds.')"
    />

    <form-group-login-timeout namespace="login_timeout"
                              :column-label="$i18n.t('Login timeout')"
                              :text="$i18n.t('In seconds.')"
    />

    <form-group-idle-timeout namespace="idle_timeout"
                             :column-label="$i18n.t('Idle timeout')"
                             :text="$i18n.t('In seconds.')"
    />

    <form-group-audit-log namespace="audit_log"
                          :column-label="$i18n.t('Save audit log in the database')"
                          enabled-value="enabled"
                          disabled-value="disabled"
    />

    <form-group-syslog-server namespace="syslog_server"
                              :column-label="$i18n.t('Syslog server')"
                              :text="$i18n.t('Optional, as host:port.')"
    />

    <form-group-syslog-protocol namespace="syslog_protocol"
                                :column-label="$i18n.t('Syslog protocol')"
                                :options="syslogProtocolOptions"
    />
  </base-form>
</template>
<script>
import {computed} from '@vue/composition-api'
import {BaseForm} from '@/components/new/'
import {syslogProtocolOptions} from '../config'
import schemaFn from '../schema'
import {
  FormGroupPort,
  FormGroupTls,
  FormGroupTlsPort,
  FormGroupTlsCert,
  FormGroupTlsKey,
  FormGroupTlsClientCa,
  FormGroupAuthorizationCacheTtl,
  FormGroupLoginTimeout,
  FormGroupIdleTimeout,
  FormGroupAuditLog,
  FormGroupSyslogServer,
  FormGroupSyslogProtocol
} from './'

const components = {
  BaseForm,

  FormGroupPort,
  FormGroupTls,
  FormGroupTlsPort,
  FormGroupTlsCert,
  FormGroupTlsKey,
  FormGroupTlsClientCa,
  FormGroupAuthorizationCacheTtl,
  FormGroupLoginTimeout,
  FormGroupIdleTimeout,
  FormGroupAuditLog,
  FormGroupSyslogServer,
  FormGroupSyslogProtocol
}

export const props = {
  form: {
    type: Object
  },
  meta: {
    type: Object
  },
  isLoading: {
    type: Boolean,
    default: false
  }
}

export const setup = (props) => {

  const schema = computed(() => schemaFn(props))

  return {
    schema,
    syslogProtocolOptions
  }
}

// @vue/component
export default {
  name: 'the-form',
  inheritAttrs: false,
  components,
  props,
  setup
}
</script>
