// AEGIS-PQC Swift Binding (direct C-header interop via CAegisPqc modulemap)
import Foundation
import CAegisPqc

public enum AegisSwiftError: Error {
    case nativeError(Int32)
}

public final class AegisPolicy {
    private var handle: OpaquePointer?

    public init() {
        self.handle = aegis_policy_create()
    }

    deinit {
        if let h = handle {
            aegis_policy_destroy(h)
        }
    }

    public var epoch: UInt64 { aegis_policy_epoch(handle) }
    public var mode: UInt8 { aegis_policy_mode(handle) }

    public func selectSigSuite(profile: UInt8) -> UInt8 {
        aegis_pqc_select_sig_suite(handle, profile)
    }

    public func applyAlgoUpdate(epoch: UInt64, algo: UInt8, status: UInt8) throws {
        let rc = aegis_policy_apply_algo_update(handle, epoch, algo, status)
        if rc != AEGIS_OK { throw AegisSwiftError.nativeError(rc) }
    }
}
