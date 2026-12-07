import { BaseViewCollectionItem } from '../../../_components/new/'
import {
  BaseFormButtonBar,
  BaseFormGroupChosenOne,
  BaseFormGroupInput,
  BaseFormGroupInputNumber,
  BaseFormGroupTextarea
} from '@/components/new/'
import TheForm from './TheForm'
import TheView from './TheView'

export {
  BaseViewCollectionItem    as BaseView,
  BaseFormButtonBar         as FormButtonBar,

  BaseFormGroupInput        as FormGroupIdentifier,
  BaseFormGroupInput        as FormGroupDescription,
  BaseFormGroupInputNumber  as FormGroupPrivilegeLevel,
  BaseFormGroupChosenOne    as FormGroupDefaultAction,
  BaseFormGroupTextarea     as FormGroupAttributes,
  BaseFormGroupTextarea     as FormGroupCommands,

  TheForm,
  TheView
}
