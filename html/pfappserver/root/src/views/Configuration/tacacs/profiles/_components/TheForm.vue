<template>
  <base-form
    :form="form"
    :meta="meta"
    :schema="schema"
    :isLoading="isLoading"
  >
    <form-group-identifier
      namespace="id"
      :column-label="$i18n.t('Identifier')"
      :disabled="!isNew && !isClone"
    />

    <form-group-description
      namespace="description"
      :column-label="$i18n.t('Description')"
    />

    <form-group-privilege-level
      namespace="privilege_level"
      :column-label="$i18n.t('Privilege level')"
      :text="$i18n.t('Privilege level granted to the administrator, from 0 to 15.')"
      min="0"
      max="15"
    />

    <form-group-default-action
      namespace="default_action"
      :column-label="$i18n.t('Default action for commands')"
      :options="defaultActionOptions"
    />

    <form-group-attributes
      namespace="attributes"
      :column-label="$i18n.t('Attributes')"
      :text="$i18n.t('One attribute per line, as name=value (mandatory) or name*value (optional). Prefix a line with [service] to only send it for that service, for example: [junos-exec] local-user-name=admin. priv-lvl is sent automatically for the shell service.')"
      rows="6"
    />

    <form-group-commands
      namespace="commands"
      :column-label="$i18n.t('Commands')"
      :text="$i18n.t(`One rule per line, as 'permit &lt;regex&gt;' or 'deny &lt;regex&gt;'. The regular expression must match the whole command line (command and arguments separated by single spaces). The first matching rule wins; the default action applies when no rule matches.`)"
      rows="10"
    />
  </base-form>
</template>
<script>
import { computed } from '@vue/composition-api'
import {
  BaseForm
} from '@/components/new/'
import { defaultActionOptions } from '../config'
import schemaFn from '../schema'
import {
  FormGroupIdentifier,
  FormGroupDescription,
  FormGroupPrivilegeLevel,
  FormGroupDefaultAction,
  FormGroupAttributes,
  FormGroupCommands
} from './'

const components = {
  BaseForm,

  FormGroupIdentifier,
  FormGroupDescription,
  FormGroupPrivilegeLevel,
  FormGroupDefaultAction,
  FormGroupAttributes,
  FormGroupCommands
}

export const props = {
  id: {
    type: String
  },
  form: {
    type: Object
  },
  meta: {
    type: Object
  },
  isNew: {
    type: Boolean,
    default: false
  },
  isClone: {
    type: Boolean,
    default: false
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
    defaultActionOptions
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
