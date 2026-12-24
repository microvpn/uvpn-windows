# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 OpenVPN Inc.
# Author: Lev Stipakov <lev@lestisoftware.fi>

project('uvpn-windows', 'c', 'cpp',
  version         : '0.2.0',
  license         : 'MPL-2.0',
  meson_version   : '>=1.1',
  default_options : [
    'cpp_std=c++17',
    'warning_level=2',
    'b_ndebug=if-release',
    'buildtype=release',
    # one self-contained set of executables: static CRT, static libdco,
    # static OpenSSL (vcpkg's x64-windows-static), so nothing else ships
    'b_vscrt=static_from_buildtype',
    'default_library=static',
  ])

if host_machine.system() != 'windows' or meson.get_compiler('cpp').get_id() != 'msvc'
  error('uvpn-windows builds on Windows with MSVC (run meson with --vsenv)')
endif

# libdco does not declare a dependency object; make one for uvpn's
# dependency('libdco').  It also carries the system libraries static OpenSSL
# needs (its .pc lists them in Libs.private, which a shared lookup skips):
# vcpkg's x64-windows-static has only static libcrypto/libssl, so uvpn's
# dependency('libssl') links those.
cc = meson.get_compiler('c')
libdco_proj = subproject('libdco')
meson.override_dependency('libdco', declare_dependency(
  link_with           : libdco_proj.get_variable('libdco'),
  include_directories : libdco_proj.get_variable('inc'),
  dependencies        : libdco_proj.get_variable('deps') +
                        [cc.find_library('crypt32'), cc.find_library('advapi32'),
                         cc.find_library('user32')]))

uvpn_proj = subproject('uvpn')

cpp = meson.get_compiler('cpp')
win_args = ['-DUNICODE', '-D_UNICODE', '-D_WIN32_WINNT=0x0A00', '-DWIN32_LEAN_AND_MEAN',
            '-DNOMINMAX', '-D_CRT_SECURE_NO_WARNINGS']
common_inc = include_directories('common')

# The product version: meson.build's, or a flavour's own (-Dversion).
# common/version.h has it for the GUI and the executables' version
# resources (common/version.rc), version.iss for the installer; each part
# a number up to 65535, as a version resource holds it
version = get_option('version') == '' ? meson.project_version() : get_option('version')
ver = version.split('.')
if ver.length() != 3
  error('version @0@: not MAJOR.MINOR.PATCH'.format(version))
endif
foreach v : ver
  if v == '' or v.strip('0123456789') != '' or v.to_int() > 65535
    error('version @0@: each part a number up to 65535'.format(version))
  endif
endforeach
configure_file(input : 'common/version.h.in', output : 'version.h',
  configuration : {'MAJOR' : ver[0], 'MINOR' : ver[1], 'PATCH' : ver[2],
                   'VERSION' : version})
configure_file(input : 'installer/version.iss.in', output : 'version.iss',
  configuration : {'VERSION' : version})
winmod = import('windows')
rc_inc = [common_inc, include_directories('.')]
service_res = winmod.compile_resources('service/uvpn-service.rc',
  include_directories : rc_inc,
  depend_files        : files('common/version.rc'))

# The flavour (flavour/flavour.py): the GUI's mode, texts, colours, logo
# and icon, and the installer's product, checked and generated at build time
python = find_program('python3', 'python')
flavour_dir = get_option('flavour') == '' ? meson.project_source_root() / 'flavour' / 'uvpn' : get_option('flavour')
# (its depfile names the logo and icon too: a new one is built in)
flavour_gen = custom_target('flavour',
  output       : ['flavour.h', 'flavour.rc', 'flavour.iss'],
  command      : [python, '-I', files('flavour/flavour.py'), 'gen', flavour_dir, '@OUTDIR@',
                  '@DEPFILE@'],
  depfile      : 'flavour.d',
  depend_files : [flavour_dir / 'flavour.json'],
  build_by_default : true)

test('flavour', python,
  args : ['-I', files('flavour/flavour.py'), 'vectors',
          meson.project_source_root() / 'subprojects' / 'uvpn' / 'test' / 'vectors' / 'flavour.json'])

# uvpn's network settings as one set (its src/netset.c): the helper parses,
# checks and applies uvpn's net-set with the same code uvpn builds it with
netset_dep = uvpn_proj.get_variable('netset_dep')

# phost: the host's side of a provider (uvpn's phost/, its docs/PROVIDER.md);
# its tests and fuzz target are uvpn's
phost_dep = dependency('uvpn-phost')

executable('uvpn-service',
  'service/main.cpp', 'service/control.c', 'service/tunnel.c', 'service/svclog.c', 'service/output.c', 'service/refusal.c', 'service/peers.c',
  'service/launch.c',
  'service/pipe.cpp', 'service/answer.c', 'service/text.c', 'service/caller.c', 'service/profiles.c', 'service/eventlog.c', 'service/sd.c', 'service/profile_check.c',
  'service/setup.cpp', 'service/netcfg.c', 'service/plan.c',
  'service/nrpt.c', 'service/helper.c', 'service/msg.c', 'service/wfp.c', 'service/netwatch.c',
  'service/winerr.c', 'service/channel.c',
  'service/wayout.c',
  'service/provider.c', 'service/provider_run.c', 'service/provider_launch.c', 'service/disk.c', 'service/disk_wmi.cpp', 'service/seat.c', 'service/token.c', 'service/rdp.c',
  service_res,
  include_directories : common_inc,
  c_args              : win_args,
  cpp_args            : win_args,
  dependencies        : [cpp.find_library('setupapi'), cpp.find_library('newdev'),
                         cpp.find_library('cfgmgr32'), cpp.find_library('advapi32'),
                         cpp.find_library('ole32'), cpp.find_library('shell32'),
                         cpp.find_library('iphlpapi'), cpp.find_library('ws2_32'),
                         cpp.find_library('fwpuclnt'), cpp.find_library('wtsapi32'),
                         cpp.find_library('userenv'), cpp.find_library('oleaut32'),
                         cpp.find_library('wbemuuid'), netset_dep, phost_dep],
  install             : true)

# The command line: a client of the service, as the GUI is
executable('uvpn-ctl',
  'ctl/main.cpp',
  winmod.compile_resources('ctl/uvpn-ctl.rc',
    include_directories : rc_inc,
    depend_files        : files('common/version.rc')),
  include_directories : common_inc,
  cpp_args            : win_args,
  dependencies        : [cpp.find_library('advapi32')],
  install             : true)

# The service's unit tests: Helper (with test/fake_netcfg.c linked in place
# of netcfg.c), profiles, the message format, the network watcher and the
# disk encryption read
test('service', executable('uvpn-service-test',
  'test/service_test.cpp', 'test/fake_netcfg.c', 'service/helper.c', 'service/msg.c',
  'service/refusal.c',
  'service/profiles.c', 'service/eventlog.c', 'service/sd.c', 'service/profile_check.c', 'service/wayout.c', 'service/netwatch.c', 'service/disk.c', 'service/disk_wmi.cpp',
  'service/seat.c', 'service/token.c', 'service/rdp.c',
  include_directories : [common_inc, include_directories('service')],
  c_args              : win_args + ['-DDATA_DIR=L"' + (meson.current_build_dir() /
                                    'service-test-data').replace('\\', '/') + '"'],
  # uvpn's own list of options that name a file, which check_profile()
  # must refuse too
  cpp_args            : win_args + ['-DUVPN_CONFIG_C="' + (meson.current_source_dir() /
                                    'subprojects/uvpn/src/config.c').replace('\\', '/') + '"'],
  dependencies        : [cpp.find_library('advapi32'), cpp.find_library('ole32'),
                         cpp.find_library('shell32'), cpp.find_library('ws2_32'),
                         cpp.find_library('iphlpapi'), cpp.find_library('oleaut32'),
                         cpp.find_library('wbemuuid'), cpp.find_library('wtsapi32'),
                         netset_dep]))

# The tunnel: how one starts and ends, with a stand-in for uvpn and for
# the network.  A process per test: they wait for timeouts, at the same time
tunnel_test = executable('uvpn-tunnel-test',
  'test/tunnel_test.cpp', 'test/tunnel_fakes.cpp', 'test/tunnel_child.c',
  'service/control.c', 'service/tunnel.c', 'service/svclog.c', 'service/output.c', 'service/refusal.c', 'service/peers.c', 'service/netwatch.c',
  'service/helper.c',
  'service/msg.c', 'service/channel.c', 'service/winerr.c',
  include_directories : [common_inc, include_directories('service')],
  c_args              : win_args,
  cpp_args            : win_args,
  dependencies        : [cpp.find_library('advapi32'), cpp.find_library('ole32'), cpp.find_library('ws2_32'),
                         cpp.find_library('iphlpapi'), netset_dep])
foreach t : ['disconnect', 'cancel', 'ignores-stop', 'closes-channel', 'never-reads',
             'slow-net-set', 'cancel-in-net-set', 'last-lines', 'refuses', 'shutdown',
             'connect-while-stopping', 'reconnect',
             'floods', 'stop-without-channel', 'asks',
             'disconnect-after-crash', 'managed',
             'floods-early', 'too-large', 'network', 'shutdown-stuck']
  test('tunnel ' + t, tunnel_test, args : [t], timeout : 60)
endforeach

# The provider: its program, the tunnel it asks for and the user's presses,
# with a stand-in for the program and for the tunnel
provider_test = executable('uvpn-provider-test',
  'test/provider_test.cpp', 'test/provider_fakes.cpp', 'test/provider_child.c',
  'service/provider.c', 'service/provider_run.c', 'service/disk.c', 'service/channel.c', 'service/winerr.c',
  include_directories : [common_inc, include_directories('service')],
  c_args              : win_args + ['-DPROVIDER_REPLACE_MS=5000'],
  cpp_args            : win_args + ['-DPROVIDER_REPLACE_MS=5000'],
  dependencies        : [cpp.find_library('advapi32'), cpp.find_library('wtsapi32'), phost_dep])
foreach t : ['start', 'none', 'tunnel-up', 'replace', 'replace-stuck', 'cancel', 'presses',
             'restart', 'restart-keeps-tunnel', 'closes-channel', 'never-reads', 'floods',
             'user-change', 'user-change-twice', 'disk', 'tunnel-died', 'shutdown',
             'press-in-start', 'exits-with-profile', 'other-tunnel', 'too-large',
             'disk-user-change']
  test('provider ' + t, provider_test, args : [t], timeout : 60)
endforeach

# The GUI's pipe: each request's reply, byte for byte, and how it is served,
# with a stand-in for the tunnel and the provider
# (meson doubles a backslash in a define)
pipe_test_args = win_args + ['-DPIPE_SDDL=L"D:P(A;;GA;;;OW)"',
                             '-DUVPN_PIPE_NAME=L"\\\\.\\pipe\\uvpn-pipe-test"', '-DDATA_DIR=L"' +
                             (meson.current_build_dir() / 'pipe-test-data').replace('\\', '/') + '"']
test('pipe', executable('uvpn-pipe-test',
  'test/pipe_test.cpp', 'service/pipe.cpp', 'service/answer.c', 'service/text.c', 'service/caller.c',
  'service/token.c', 'service/profiles.c', 'service/profile_check.c', 'service/eventlog.c',
  'service/sd.c', 'service/winerr.c',
  include_directories : [common_inc, include_directories('service')],
  c_args              : pipe_test_args,
  cpp_args            : pipe_test_args,
  dependencies        : [cpp.find_library('advapi32'), cpp.find_library('ole32'),
                         cpp.find_library('shell32')]))

# The log "Show log" reads
test('svclog', executable('uvpn-svclog-test',
  'test/svclog_test.c', 'service/svclog.c',
  include_directories : include_directories('service'),
  c_args              : win_args))

# The channel to uvpn, but not how it is made
test('channel', executable('uvpn-channel-test',
  'test/channel_test.c', 'service/channel.c', 'service/winerr.c',
  include_directories : include_directories('service'),
  c_args              : win_args,
  dependencies        : [cc.find_library('advapi32'), cc.find_library('ole32')]))

# What uvpn prints, on its way to the log
test('output', executable('uvpn-output-test',
  'test/output_test.c', 'service/output.c', 'service/svclog.c',
  include_directories : include_directories('service'),
  c_args              : win_args))

# What uvpn reports of its peers, as the status has it
test('peers', executable('uvpn-peers-test',
  'test/peers_test.c', 'service/peers.c', 'service/msg.c',
  include_directories : include_directories('service'),
  c_args              : win_args,
  dependencies        : [cc.find_library('ws2_32')]))

# What a net-set puts in force: its routes, the addresses kept outside
test('plan', executable('uvpn-plan-test',
  'test/plan_test.c', 'service/plan.c', 'service/wayout.c',
  include_directories : include_directories('service'),
  c_args              : win_args,
  dependencies        : [cc.find_library('ws2_32'), netset_dep]))

# The way out to a server, from route tables made up in the test
test('wayout', executable('uvpn-wayout-test',
  'test/wayout_test.c', 'service/wayout.c',
  include_directories : include_directories('service'),
  c_args              : win_args,
  dependencies        : [cc.find_library('ws2_32')]))

# The GUI's model (the status parsed, rates, peaks, the graph) and what it
# says of it, with the cases of uvpn's status contract (its docs/STATUS.md)
test('gui', executable('uvpn-gui-test',
  'test/gui_test.cpp', 'gui/model.cpp', 'gui/format.cpp', 'gui/map_sim.cpp', 'gui/motion.cpp',
  'gui/managed.cpp', flavour_gen[0],
  include_directories : [common_inc, include_directories('gui')],
  cpp_args            : win_args),
  env : {'UVPN_VECTORS' : meson.project_source_root() / 'subprojects' / 'uvpn' / 'test' / 'vectors'})

subdir('gui')

# A mock provider for managed mode's tests and demo: a portable core (no
# platform in it) and a Windows shell on the service's channel.  Installed
# only by an installer built with -Dprovider=mock.
mock_provider = executable('uvpn-mock-provider',
  'test/provider/mock_main.c', 'test/provider/mock_core.c',
  c_args              : win_args,
  dependencies        : [cc.find_library('ole32'), cc.find_library('shell32'),
                         cc.find_library('ws2_32')])

# The provider the installer ships and registers (installer/uvpn.iss), from
# -Dprovider: none, the mock, or a program of the build's maker
provider = get_option('provider')
provider_iss = configuration_data()
# Windows' separators, which Inno Setup's ExtractFileName takes
provider_exe = provider == 'mock' ? meson.current_build_dir() / 'uvpn-mock-provider.exe' : provider
provider_iss.set('PROVIDER_EXE', provider_exe.replace('/', '\\'))
provider_iss.set('PROVIDER_MOCK', provider == 'mock' ? '1' : '')
configure_file(input : 'installer/provider.iss.in', output : 'provider.iss',
  configuration : provider_iss)
