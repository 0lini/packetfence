import store from '@/store'
import BasesStoreModule from '../../bases/_store'

const TheTabs = () => import(/* webpackChunkName: "ConfigurationPoliciesAccessControl" */ '../../_components/TheTabsTacacs')

export const beforeEnter = (to, from, next = () => {}) => {
  if (!store.state.$_bases)
    store.registerModule('$_bases', BasesStoreModule)
  next()
}

export default [
  {
    path: 'tacacs/general',
    name: 'tacacsGeneral',
    component: TheTabs,
    props: () => ({ tab: 'tacacsGeneral' }),
    beforeEnter
  }
]
