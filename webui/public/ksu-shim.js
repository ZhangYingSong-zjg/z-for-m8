// z-for-m8 compatibility shim for WebUI X v683, whose injected KernelSU
// runtime fails to parse (window.ksu / window.mod stay undefined). This file
// runs before the app bundle and recreates the legacy ksu APIs on top of the
// raw __mmrlx_bridge object. It does nothing when the host already provides
// window.ksu (official KernelSU / fixed WebUI X).
(function () {
  'use strict'

  if (typeof window === 'undefined') return
  if (window.ksu !== undefined) return

  var bridge = window.__mmrlx_bridge
  if (!bridge || typeof bridge.invoke !== 'function') return

  function invoke(name, args) {
    var raw = bridge.invoke('ksu', name, JSON.stringify(args))
    if (typeof raw !== 'string') return raw

    var parsed
    try {
      parsed = JSON.parse(raw)
    } catch (err) {
      return raw
    }

    if (parsed && typeof parsed === 'object') {
      if (Object.prototype.hasOwnProperty.call(parsed, 'e')) {
        throw new Error(String(parsed.e || 'ksu.' + name + ' failed'))
      }
      if (Object.prototype.hasOwnProperty.call(parsed, 'v')) {
        return parsed.v
      }
    }
    return parsed
  }

  function exec(command, options, callback) {
    if (arguments.length === 1) {
      return invoke('exec', [String(command)])
    }

    var opts = typeof options === 'string' ? options : JSON.stringify(options || {})
    var callbackName = callback

    if (typeof callback === 'function') {
      callbackName = 'ksu_cb_' + Date.now() + '_' + Math.floor(Math.random() * 1e6)
      var callbackFn = callback
      window[callbackName] = function (code, stdout, stderr) {
        delete window[callbackName]
        callbackFn(code, stdout, stderr)
      }
    }

    if (typeof callbackName !== 'string' || callbackName.length === 0) {
      return invoke('exec', [String(command)])
    }

    return invoke('exec', [String(command), opts, callbackName])
  }

  window.ksu = {
    exec: exec,
    toast: function (message) {
      return invoke('toast', [String(message == null ? '' : message)])
    },
    moduleInfo: function () {
      return invoke('moduleInfo', [])
    },
    listPackages: function (type) {
      return invoke('listPackages', [String(type || 'all')])
    },
    getPackagesInfo: function (packages) {
      return invoke('getPackagesInfo', [packages])
    },
  }
})()