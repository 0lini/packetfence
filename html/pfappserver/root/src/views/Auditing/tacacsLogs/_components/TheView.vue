<template>
  <b-form @submit.prevent ref="rootRef">
    <b-card no-body>
      <b-card-header>
        <b-button-close @click="goToCollection" v-b-tooltip.hover.left.d300 :title="$t('Close [ESC]')"><icon name="times"></icon></b-button-close>
        <h4 class="mb-0">{{ $t('TACACS+ Audit Log Entry')}} <strong v-text="id"></strong></h4>
      </b-card-header>
      <base-form-group :column-label="$t('Created At')">{{ item.created_at }}</base-form-group>
      <base-form-group :column-label="$t('Type')">{{ item.type }}</base-form-group>
      <base-form-group :column-label="$t('Action')">{{ item.action }}</base-form-group>
      <base-form-group :column-label="$t('Result')">
        <b-badge v-if="item.result" pill :variant="resultVariant(item.result)">{{ item.result }}</b-badge>
      </base-form-group>
      <base-form-group :column-label="$t('Reason')">{{ item.reason }}</base-form-group>
      <base-form-group :column-label="$t('User Name')">{{ item.user_name }}</base-form-group>
      <base-form-group :column-label="$t('Switch Identifier')">{{ item.switch_id }}</base-form-group>
      <base-form-group :column-label="$t('Switch IP Address')">{{ item.switch_ip }}</base-form-group>
      <base-form-group :column-label="$t('Remote Address')">{{ item.rem_addr }}</base-form-group>
      <base-form-group :column-label="$t('Port')">{{ item.port }}</base-form-group>
      <base-form-group :column-label="$t('Privilege Level')">{{ item.priv_lvl }}</base-form-group>
      <base-form-group :column-label="$t('Service')">{{ item.service }}</base-form-group>
      <base-form-group :column-label="$t('Command')"><div class="text-pre">{{ item.command }}</div></base-form-group>
      <base-form-group :column-label="$t('Arguments')">
        <ul v-if="Array.isArray(args)" class="mb-0 pl-3">
          <li v-for="(arg, index) in args" :key="index"><code>{{ arg }}</code></li>
        </ul>
        <div v-else class="text-pre">{{ args }}</div>
      </base-form-group>
      <base-form-group :column-label="$t('Profile')">{{ item.profile }}</base-form-group>
      <base-form-group :column-label="$t('Session ID')">{{ item.session_id }}</base-form-group>
      <base-form-group :column-label="$t('Task ID')">{{ item.task_id }}</base-form-group>
    </b-card>
  </b-form>
</template>

<script>
import {
  BaseFormGroup
} from '@/components/new/'

const components = {
  BaseFormGroup
}

const props = {
  id: {
    type: String
  }
}

import { computed, ref, toRefs, watch } from '@vue/composition-api'
import useEventEscapeKey from '@/composables/useEventEscapeKey'
import useEventJail from '@/composables/useEventJail'
import { useRouter } from '../_router'

const resultVariants = {
  pass: 'success',
  fail: 'danger',
  error: 'warning'
}
const resultVariant = result => resultVariants[result] || 'secondary'

// `args` is a JSON-encoded array of strings, fall back to the raw text
const parseArgs = args => {
  if (Array.isArray(args))
    return args
  if (!args)
    return args
  try {
    const parsed = JSON.parse(args)
    if (Array.isArray(parsed))
      return parsed
  } catch (e) {
    // noop
  }
  return args
}

const setup = (props, context) => {

  const {
    id
  } = toRefs(props)

  const { root: { $router, $store } = {} } = context

  const {
    goToCollection
  } = useRouter($router)

  // template refs
  const rootRef = ref(null)
  useEventJail(rootRef)
  const escapeKey = useEventEscapeKey(rootRef)
  watch(escapeKey, () => goToCollection())

  const item = ref({})
  $store.dispatch(`$_tacacs_logs/getItem`, id.value).then(_item => {
    item.value = _item
  })

  const args = computed(() => parseArgs(item.value.args))

  return {
    rootRef,
    item,
    args,
    resultVariant,
    goToCollection
  }
}

export default {
  name: 'the-view',
  components,
  props,
  setup
}
</script>
