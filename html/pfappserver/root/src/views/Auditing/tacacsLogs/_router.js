import store from '@/store'
import StoreModule from './_store'

export const useRouter = $router => {
  return {
    goToCollection: () => $router.push({ name: 'tacacslogs' }),
    goToItem: params => $router
      .push({ name: 'tacacslog', params })
      .catch(e => { if (e.name !== "NavigationDuplicated") throw e })
  }
}

const TheSearch = () => import(/* webpackChunkName: "Auditing" */ './_components/TheSearch')
const TheView = () => import(/* webpackChunkName: "Auditing" */ './_components/TheView')

export const beforeEnter = (to, from, next = () => {}) => {
  if (!store.state.$_tacacs_logs) {
    store.registerModule('$_tacacs_logs', StoreModule)
  }
  next()
}

export default [
  {
    path: 'tacacslogs/search',
    name: 'tacacslogs',
    component: TheSearch,
    meta: {
      can: 'read tacacs_log',
      isFailRoute: true,
      saveSearchNamespace: 'tacacsLogs'
    },
    beforeEnter
  },
  {
    path: 'tacacslog/:id',
    name: 'tacacslog',
    component: TheView,
    props: (route) => ({ storeName: '$_tacacs_logs', id: route.params.id }),
    beforeEnter: (to, from, next) => {
      beforeEnter()
      store.dispatch('$_tacacs_logs/getItem', to.params.id).finally(() => {
        next()
      })
    },
    meta: {
      can: 'read tacacs_log'
    }
  }
]
