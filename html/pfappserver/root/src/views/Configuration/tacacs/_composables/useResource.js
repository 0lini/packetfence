import { computed } from '@vue/composition-api'
import i18n from '@/utils/locale'

export const useServices = () => computed(() => {
  return {
    message: i18n.t('Modifying the TACACS+ configuration requires the pftacacs service to be restarted.'),
    services: [
      'pftacacs'
    ]
  }
})
