# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>

gui_res = winmod.compile_resources('uvpn-gui.rc',
  include_directories : rc_inc,
  depends : flavour_gen,
  depend_files : files('../common/version.rc', 'uvpn-gui.manifest', 'icons/connected.ico',
                       'icons/connecting.ico', 'icons/disconnected.ico'))

executable('uvpn-gui',
  'main.cpp', 'canvas.cpp', 'format.cpp', 'model.cpp', 'views.cpp', 'window.cpp', 'a11y.cpp',
  'map.cpp', 'map_sim.cpp', 'motion.cpp', 'managed.cpp',
  gui_res, flavour_gen[0],
  include_directories : [common_inc, include_directories('..')], # and version.h
  cpp_args            : win_args,
  win_subsystem       : 'windows',
  dependencies        : [cpp.find_library('comctl32'), cpp.find_library('comdlg32'),
                         cpp.find_library('shell32'), cpp.find_library('user32'),
                         cpp.find_library('gdi32'), cpp.find_library('d2d1'),
                         cpp.find_library('d3d11'), cpp.find_library('dxgi'),
                         cpp.find_library('dcomp'), cpp.find_library('dwrite'),
                         cpp.find_library('dwmapi'), cpp.find_library('uxtheme'),
                         cpp.find_library('uiautomationcore'), cpp.find_library('oleaut32'),
                         cpp.find_library('wtsapi32'), cpp.find_library('shlwapi'),
                         cpp.find_library('windowscodecs')],
  install             : true)
