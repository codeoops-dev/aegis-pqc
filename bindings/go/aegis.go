// Package aegis provides Go (cgo) bindings to the AEGIS-PQC universal C-ABI library.
package aegis

/*
#cgo CFLAGS: -I../c
#cgo LDFLAGS: -L../../target/release -laegis_pqc
#include "aegis_pqc.h"
*/
import "C"
import (
	"errors"
	"fmt"
	"unsafe"
)

const (
	ProfileCryptoWeb            uint8 = C.AEGIS_PROFILE_CRYPTO_WEB
	ProfileBankingCritical      uint8 = C.AEGIS_PROFILE_BANKING_CRITICAL
	ProfileSingularityEmergency uint8 = C.AEGIS_PROFILE_SINGULARITY_EMERGENCY

	AlgoMlDsa87     uint8 = C.AEGIS_ALGO_ML_DSA_87
	StatusCompromised uint8 = C.AEGIS_STATUS_COMPROMISED
)

type Policy struct {
	ptr *C.AegisPolicyHandle
}

func NewPolicy() (*Policy, error) {
	p := C.aegis_policy_create()
	if p == nil {
		return nil, errors.New("aegis: failed to create SPARK policy handle")
	}
	return &Policy{ptr: p}, nil
}

func (p *Policy) Close() {
	if p.ptr != nil {
		C.aegis_policy_destroy(p.ptr)
		p.ptr = nil
	}
}

func (p *Policy) Epoch() uint64                 { return uint64(C.aegis_policy_epoch(p.ptr)) }
func (p *Policy) Mode() uint8                   { return uint8(C.aegis_policy_mode(p.ptr)) }
func (p *Policy) SelectSigSuite(prof uint8) uint8 { return uint8(C.aegis_pqc_select_sig_suite(p.ptr, C.uint8_t(prof))) }
func (p *Policy) SelectKemSuite(prof uint8) uint8 { return uint8(C.aegis_pqc_select_kem_suite(p.ptr, C.uint8_t(prof))) }

func (p *Policy) ApplyAlgoUpdate(epoch uint64, algo, status uint8) error {
	rc := C.aegis_policy_apply_algo_update(p.ptr, C.uint64_t(epoch), C.uint8_t(algo), C.uint8_t(status))
	if rc != C.AEGIS_OK {
		return fmt.Errorf("aegis: apply_algo_update failed with code %d", int(rc))
	}
	return nil
}

type SigKeypair struct {
	ptr *C.AegisSigKeypairHandle
}

func (p *Policy) SigKeygen(profile, suite uint8) (*SigKeypair, error) {
	var kp *C.AegisSigKeypairHandle
	rc := C.aegis_sig_keygen(p.ptr, C.uint8_t(profile), C.uint8_t(suite), &kp)
	if rc != C.AEGIS_OK {
		return nil, fmt.Errorf("aegis: sig_keygen failed (%d)", int(rc))
	}
	return &SigKeypair{ptr: kp}, nil
}

func (k *SigKeypair) Close() {
	if k.ptr != nil {
		C.aegis_sig_keypair_destroy(k.ptr)
		k.ptr = nil
	}
}

func (p *Policy) Sign(profile uint8, kp *SigKeypair, msg []byte) ([]byte, error) {
	var out C.AegisBytes
	var msgPtr *C.uint8_t
	if len(msg) > 0 {
		msgPtr = (*C.uint8_t)(unsafe.Pointer(&msg[0]))
	}
	rc := C.aegis_sig_sign(p.ptr, C.uint8_t(profile), kp.ptr, msgPtr, C.size_t(len(msg)), &out)
	if rc != C.AEGIS_OK {
		return nil, fmt.Errorf("aegis: sig_sign failed (%d)", int(rc))
	}
	defer C.aegis_bytes_free(out)
	return C.GoBytes(unsafe.Pointer(out.ptr), C.int(out.len)), nil
}
