import {
  BaseFormButtonBar,
  BaseFormGroupChosenOne,
  BaseFormGroupInput,
  BaseFormGroupInputNumber,
  BaseFormGroupSwitch
} from '@/components/new/'
import {BaseViewResource} from '../../../_components/new/'
import TheForm from './TheForm'
import TheView from './TheView'

export {
  BaseFormButtonBar as FormButtonBar,

  BaseFormGroupInputNumber as FormGroupPort,
  BaseFormGroupSwitch as FormGroupTls,
  BaseFormGroupInputNumber as FormGroupTlsPort,
  BaseFormGroupInput as FormGroupTlsCert,
  BaseFormGroupInput as FormGroupTlsKey,
  BaseFormGroupInput as FormGroupTlsClientCa,
  BaseFormGroupInputNumber as FormGroupAuthorizationCacheTtl,
  BaseFormGroupInputNumber as FormGroupLoginTimeout,
  BaseFormGroupInputNumber as FormGroupIdleTimeout,
  BaseFormGroupSwitch as FormGroupAuditLog,
  BaseFormGroupInput as FormGroupSyslogServer,
  BaseFormGroupChosenOne as FormGroupSyslogProtocol,

  BaseViewResource as BaseView,
  TheForm,
  TheView
}
