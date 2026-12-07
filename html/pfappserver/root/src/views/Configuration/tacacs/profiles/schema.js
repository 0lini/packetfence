import store from '@/store'
import i18n from '@/utils/locale'
import yup from '@/utils/yup'

yup.addMethod(yup.string, 'tacacsProfileIdNotExistsExcept', function (exceptId = '', message) {
  return this.test({
    name: 'tacacsProfileIdNotExistsExcept',
    message: message || i18n.t('Identifier exists.'),
    test: (value) => {
      if (!value || value.toLowerCase() === exceptId.toLowerCase()) return true
      return store.dispatch('config/getTacacsProfiles').then(response => {
        return response.filter(tacacsProfile => tacacsProfile.id.toLowerCase() === value.toLowerCase()).length === 0
      }).catch(() => {
        return true
      })
    }
  })
})

export default (props) => {
  const {
    id,
    isNew,
    isClone
  } = props

  return yup.object().shape({
    id: yup.string()
      .nullable()
      .required(i18n.t('Identifier required.'))
      .tacacsProfileIdNotExistsExcept((!isNew && !isClone) ? id : undefined, i18n.t('Identifier exists.')),
    description: yup.string().nullable().label(i18n.t('Description')),
    privilege_level: yup.string()
      .nullable()
      .required(i18n.t('Privilege level required.'))
      .minAsInt(0, i18n.t('Minimum 0.'))
      .maxAsInt(15, i18n.t('Maximum 15.')),
    default_action: yup.string().nullable().label(i18n.t('Action')),
    attributes: yup.string().nullable().label(i18n.t('Attributes')),
    commands: yup.string().nullable().label(i18n.t('Commands'))
  })
}
