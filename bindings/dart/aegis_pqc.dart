/// AEGIS-PQC Dart / Flutter Binding (built-in `dart:ffi`, zero external packages).
import 'dart:ffi';
import 'dart:io';

final class AegisBytes extends Struct {
  external Pointer<Uint8> ptr;
  @Size()
  external int len;
  @Size()
  external int cap;
}

typedef _PolicyCreateNative = Pointer<Void> Function();
typedef _PolicyCreateDart = Pointer<Void> Function();
typedef _PolicyDestroyNative = Void Function(Pointer<Void>);
typedef _PolicyDestroyDart = void Function(Pointer<Void>);
typedef _PolicyEpochNative = Uint64 Function(Pointer<Void>);
typedef _PolicyEpochDart = int Function(Pointer<Void>);
typedef _PolicyModeNative = Uint8 Function(Pointer<Void>);
typedef _PolicyModeDart = int Function(Pointer<Void>);
typedef _SelectSuiteNative = Uint8 Function(Pointer<Void>, Uint8);
typedef _SelectSuiteDart = int Function(Pointer<Void>, int);
typedef _ApplyUpdateNative = Int32 Function(Pointer<Void>, Uint64, Uint8, Uint8);
typedef _ApplyUpdateDart = int Function(Pointer<Void>, int, int, int);

class AegisPqc {
  late final DynamicLibrary _lib;
  late final Pointer<Void> _policy;
  late final _PolicyDestroyDart _destroy;
  late final _PolicyEpochDart _epoch;
  late final _PolicyModeDart _mode;
  late final _SelectSuiteDart _selectSig;
  late final _ApplyUpdateDart _applyUpdate;

  AegisPqc([String? libraryPath]) {
    final path = libraryPath ?? _defaultPath();
    _lib = DynamicLibrary.open(path);
    final create = _lib.lookupFunction<_PolicyCreateNative, _PolicyCreateDart>('aegis_policy_create');
    _destroy = _lib.lookupFunction<_PolicyDestroyNative, _PolicyDestroyDart>('aegis_policy_destroy');
    _epoch = _lib.lookupFunction<_PolicyEpochNative, _PolicyEpochDart>('aegis_policy_epoch');
    _mode = _lib.lookupFunction<_PolicyModeNative, _PolicyModeDart>('aegis_policy_mode');
    _selectSig = _lib.lookupFunction<_SelectSuiteNative, _SelectSuiteDart>('aegis_pqc_select_sig_suite');
    _applyUpdate = _lib.lookupFunction<_ApplyUpdateNative, _ApplyUpdateDart>('aegis_policy_apply_algo_update');
    _policy = create();
  }

  static String _defaultPath() {
    if (Platform.isWindows) return 'target/release/aegis_pqc.dll';
    if (Platform.isMacOS) return 'target/release/libaegis_pqc.dylib';
    return 'target/release/libaegis_pqc.so';
  }

  int get epoch => _epoch(_policy);
  int get mode => _mode(_policy);
  int selectSigSuite(int profile) => _selectSig(_policy, profile);

  void applyAlgoUpdate(int newEpoch, int algoId, int newStatus) {
    final rc = _applyUpdate(_policy, newEpoch, algoId, newStatus);
    if (rc != 0) throw StateError('AEGIS-PQC SPARK policy rejected update: $rc');
  }

  void dispose() => _destroy(_policy);
}
