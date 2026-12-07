import { pfSearchConditionType as conditionType } from '@/globals/pfSearch'
import { pfFormatters as formatter } from '@/globals/pfFormatters'
import makeSearch from '@/store/factory/search'
import api from './_api'

export const useSearch = makeSearch('tacacsLogs', {
  api,
  columns: [
    {
      key: 'selected',
      thStyle: 'width: 40px;', tdClass: 'text-center',
      locked: true
    },
    {
      key: 'id',
      label: 'Log ID', // i18n defer
      required: true,
      searchable: false,
      sortable: true
    },
    {
      key: 'created_at',
      label: 'Created At', // i18n defer
      searchable: false,
      sortable: true,
      visible: true,
      formatter: formatter.datetimeIgnoreZero
    },
    {
      key: 'type',
      label: 'Type', // i18n defer
      searchable: false,
      sortable: true,
      visible: true
    },
    {
      key: 'action',
      label: 'Action', // i18n defer
      searchable: false,
      sortable: true,
      visible: true
    },
    {
      key: 'result',
      label: 'Result', // i18n defer
      searchable: false,
      sortable: true,
      visible: true
    },
    {
      key: 'user_name',
      label: 'User Name', // i18n defer
      searchable: true,
      sortable: true,
      visible: true
    },
    {
      key: 'switch_id',
      label: 'Switch', // i18n defer
      searchable: true,
      sortable: true,
      visible: true
    },
    {
      key: 'switch_ip',
      label: 'Switch IP Address', // i18n defer
      searchable: true,
      sortable: true
    },
    {
      key: 'rem_addr',
      label: 'Remote Address', // i18n defer
      searchable: false,
      sortable: true
    },
    {
      key: 'port',
      label: 'Port', // i18n defer
      searchable: false,
      sortable: true
    },
    {
      key: 'priv_lvl',
      label: 'Privilege Level', // i18n defer
      searchable: false,
      sortable: true
    },
    {
      key: 'service',
      label: 'Service', // i18n defer
      searchable: false,
      sortable: true
    },
    {
      key: 'command',
      label: 'Command', // i18n defer
      searchable: true,
      sortable: true,
      visible: true
    },
    {
      key: 'profile',
      label: 'Profile', // i18n defer
      searchable: false,
      sortable: true,
      visible: true
    },
    {
      key: 'session_id',
      label: 'Session ID', // i18n defer
      searchable: false,
      sortable: true
    },
    {
      key: 'task_id',
      label: 'Task ID', // i18n defer
      searchable: false,
      sortable: true
    },
    {
      key: 'reason',
      label: 'Reason', // i18n defer
      searchable: false,
      sortable: true,
      visible: true
    },
    {
      key: 'args',
      label: 'Arguments', // i18n defer
      searchable: false,
      sortable: false
    },
    {
      key: 'buttons',
      class: 'text-right p-0',
      locked: true
    }
  ],
  fields: [
    {
      value: 'id',
      text: 'Log ID', // i18n defer
      types: [conditionType.INTEGER]
    },
    {
      value: 'action',
      text: 'Action', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'args',
      text: 'Arguments', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'command',
      text: 'Command', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'created_at',
      text: 'Created', // i18n defer
      types: [conditionType.DATETIME]
    },
    {
      value: 'port',
      text: 'Port', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'priv_lvl',
      text: 'Privilege Level', // i18n defer
      types: [conditionType.INTEGER]
    },
    {
      value: 'profile',
      text: 'Profile', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'reason',
      text: 'Reason', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'rem_addr',
      text: 'Remote Address', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'result',
      text: 'Result', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'service',
      text: 'Service', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'session_id',
      text: 'Session ID', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'switch_id',
      text: 'Switch ID', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'switch_ip',
      text: 'Switch IP Address', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'task_id',
      text: 'Task ID', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'type',
      text: 'Type', // i18n defer
      types: [conditionType.SUBSTRING]
    },
    {
      value: 'user_name',
      text: 'User Name', // i18n defer
      types: [conditionType.SUBSTRING]
    }
  ],
  sortBy: 'created_at',
  sortDesc: true
})
