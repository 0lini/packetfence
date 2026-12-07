import apiCall from '@/utils/api'

export default {
  list: params => {
    return apiCall.get('config/tacacs_profiles', { params }).then(response => {
      return response.data
    })
  },
  listOptions: () => {
    return apiCall.options('config/tacacs_profiles').then(response => {
      return response.data
    })
  },
  item: id => {
    return apiCall.get(['config', 'tacacs_profile', id]).then(response => {
      return response.data.item
    })
  },
  itemOptions: id => {
    return apiCall.options(['config', 'tacacs_profile', id]).then(response => {
      return response.data
    })
  },
  create: data => {
    return apiCall.post('config/tacacs_profiles', data).then(response => {
      return response.data
    })
  },
  update: data => {
    return apiCall.patch(['config', 'tacacs_profile', data.id], data).then(response => {
      return response.data
    })
  },
  delete: id => {
    return apiCall.delete(['config', 'tacacs_profile', id])
  },
  search: data => {
    return apiCall.post('config/tacacs_profiles/search', data).then(response => {
      return response.data
    })
  }
}
