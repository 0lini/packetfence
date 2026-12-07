import store from '@/store'
import StoreModule from './_store'

const TheTabs = () => import(/* webpackChunkName: "ConfigurationPoliciesAccessControl" */ '../../_components/TheTabsTacacs')
const TheView = () => import(/* webpackChunkName: "ConfigurationPoliciesAccessControl" */ './_components/TheView')

export const useRouter = $router => {
  return {
    goToCollection: () => $router.push({ name: 'tacacsProfiles' }),
    goToItem: params => $router
      .push({ name: 'tacacsProfile', params })
      .catch(e => { if (e.name !== "NavigationDuplicated") throw e }),
    goToClone: params => $router.push({ name: 'cloneTacacsProfile', params }),
    goToNew: () => $router.push({ name: 'newTacacsProfile' })
  }
}

export const beforeEnter = (to, from, next = () => {}) => {
  if (!store.state.$_tacacs_profiles)
    store.registerModule('$_tacacs_profiles', StoreModule)
  next()
}

export default [
  {
    path: 'tacacs/profiles',
    name: 'tacacsProfiles',
    component: TheTabs,
    props: () => ({ tab: 'tacacsProfiles' }),
    beforeEnter
  },
  {
    path: 'tacacs/profiles/new',
    name: 'newTacacsProfile',
    component: TheView,
    props: () => ({ isNew: true }),
    beforeEnter
  },
  {
    path: 'tacacs/profile/:id',
    name: 'tacacsProfile',
    component: TheView,
    props: (route) => ({ id: route.params.id }),
    beforeEnter: (to, from, next) => {
      beforeEnter()
      store.dispatch('$_tacacs_profiles/getTacacsProfile', to.params.id).then(() => {
        next()
      })
    }
  },
  {
    path: 'tacacs/profile/:id/clone',
    name: 'cloneTacacsProfile',
    component: TheView,
    props: (route) => ({ id: route.params.id, isClone: true }),
    beforeEnter: (to, from, next) => {
      beforeEnter()
      store.dispatch('$_tacacs_profiles/getTacacsProfile', to.params.id).then(() => {
        next()
      })
    }
  }
]
