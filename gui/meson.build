# SPDX-License-Identifier: MPL-2.0

gui_res = winmod.compile_resources('uvpn-gui.rc',
  include_directories : rc_inc,
  depend_files : files('../common/version.rc', 'uvpn-gui.manifest', 'icons/connected.ico',
                       'icons/connecting.ico', 'icons/disconnected.ico'))

executable('uvpn-gui',
  'main.cpp', gui_res,
  include_directories : common_inc,
  cpp_args            : win_args,
  win_subsystem       : 'windows',
  dependencies        : [cpp.find_library('comctl32'), cpp.find_library('comdlg32'),
                         cpp.find_library('shell32'), cpp.find_library('user32'),
                         cpp.find_library('gdi32')],
  install             : true)
