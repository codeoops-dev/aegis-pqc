pragma SPARK_Mode (On);

package Aegis_Types with
   Pure
is

   --  Three orthogonal asymmetric mathematical hardness families + symmetric AEAD.
   type Math_Family is (
      Classical_ECC,
      Lattice_ML,
      Hash_SLH,
      Symmetric_AEAD
   );

   for Math_Family use (
      Classical_ECC  => 0,
      Lattice_ML     => 1,
      Hash_SLH       => 2,
      Symmetric_AEAD => 3
   );

   type Algo_Kind is (
      Kind_KEM,
      Kind_Signature,
      Kind_AEAD
   );

   --  Concrete cryptographic primitives managed by AEGIS-PQC.
   type Algo_Id is (
      Algo_X25519,
      Algo_ML_KEM_768,
      Algo_ML_KEM_1024,
      Algo_Ed25519,
      Algo_ML_DSA_65,
      Algo_ML_DSA_87,
      Algo_SLH_DSA_SHAKE_256f,
      Algo_AES_256_GCM,
      Algo_ChaCha20_Poly1305
   );

   for Algo_Id use (
      Algo_X25519             => 0,
      Algo_ML_KEM_768         => 1,
      Algo_ML_KEM_1024        => 2,
      Algo_Ed25519            => 3,
      Algo_ML_DSA_65          => 4,
      Algo_ML_DSA_87          => 5,
      Algo_SLH_DSA_SHAKE_256f => 6,
      Algo_AES_256_GCM        => 7,
      Algo_ChaCha20_Poly1305  => 8
   );

   Algo_Count : constant := 9;

   --  Monotonic revocation lattice:
   --  Active (0) -> Deprecated (1) -> Compromised (2) -> Revoked (3).
   type Algo_Status is (
      Active,
      Deprecated,
      Compromised,
      Revoked
   );

   for Algo_Status use (
      Active      => 0,
      Deprecated  => 1,
      Compromised => 2,
      Revoked     => 3
   );

   --  Runtime Integrity & Anti-Injection Latch:
   --  Unverified (0) -> Verified (1) -> Tampered (2).
   --  Tampered is a PERMANENT ABSORBING LOCKOUT STATE (one-way kill-latch).
   type Integrity_Status is (
      Integrity_Unverified,
      Integrity_Verified,
      Integrity_Tampered
   );

   for Integrity_Status use (
      Integrity_Unverified => 0,
      Integrity_Verified   => 1,
      Integrity_Tampered   => 2
   );

   type Epoch_Type is mod 2**64;
   type Byte_Type is mod 2**8;
   type Digest_32 is array (0 .. 31) of Byte_Type;

   type Security_Profile is (
      Profile_Crypto_Web,
      Profile_Banking_Critical,
      Profile_Singularity_Emergency
   );

   for Security_Profile use (
      Profile_Crypto_Web            => 0,
      Profile_Banking_Critical      => 1,
      Profile_Singularity_Emergency => 2
   );

   --  Global resilience posture derived deterministically from algorithm
   --  statuses AND runtime integrity / RAM-seal verification.
   type System_Mode is (
      Mode_Normal,
      Mode_Degraded,
      Mode_Singularity_Hash_Only,
      Mode_Halted_Fail_Closed
   );

   for System_Mode use (
      Mode_Normal                => 0,
      Mode_Degraded              => 1,
      Mode_Singularity_Hash_Only => 2,
      Mode_Halted_Fail_Closed    => 3
   );

   type Suite_Id is (
      Suite_None,
      Suite_Web_KEM_Hybrid,
      Suite_Banking_KEM_Hybrid,
      Suite_Web_Sig_Hybrid,
      Suite_Banking_Sig_Hybrid,
      Suite_Fallback_Sig_ECC_Hash,
      Suite_Fallback_Sig_Lattice_Hash,
      Suite_Singularity_Sig_Hash_Only
   );

   for Suite_Id use (
      Suite_None                      => 0,
      Suite_Web_KEM_Hybrid            => 1,
      Suite_Banking_KEM_Hybrid        => 2,
      Suite_Web_Sig_Hybrid            => 3,
      Suite_Banking_Sig_Hybrid        => 4,
      Suite_Fallback_Sig_ECC_Hash     => 5,
      Suite_Fallback_Sig_Lattice_Hash => 6,
      Suite_Singularity_Sig_Hash_Only => 7
   );

   type Update_Result is (
      Update_Ok,
      Err_Epoch_Downgrade,
      Err_Non_Monotonic_Status,
      Err_Invalid_Input,
      Err_Not_Initialized,
      Err_Tamper_Detected
   );

   for Update_Result use (
      Update_Ok                => 0,
      Err_Epoch_Downgrade      => 1,
      Err_Non_Monotonic_Status => 2,
      Err_Invalid_Input        => 3,
      Err_Not_Initialized      => 4,
      Err_Tamper_Detected      => 5
   );

   type Status_Table is array (Algo_Id) of Algo_Status;

   type Policy_State is record
      Epoch           : Epoch_Type       := 0;
      Statuses        : Status_Table     := [others => Active];
      Initialized     : Boolean          := False;
      Integrity       : Integrity_Status := Integrity_Unverified;
      Baseline_Digest : Digest_32        := [others => 0];
      Guard_Seal      : Epoch_Type       := 0;
   end record;

   function Family_Of (A : Algo_Id) return Math_Family is
     (case A is
         when Algo_X25519 | Algo_Ed25519                     => Classical_ECC,
         when Algo_ML_KEM_768 | Algo_ML_KEM_1024 |
              Algo_ML_DSA_65 | Algo_ML_DSA_87                => Lattice_ML,
         when Algo_SLH_DSA_SHAKE_256f                        => Hash_SLH,
         when Algo_AES_256_GCM | Algo_ChaCha20_Poly1305      => Symmetric_AEAD);

   function Kind_Of (A : Algo_Id) return Algo_Kind is
     (case A is
         when Algo_X25519 | Algo_ML_KEM_768 | Algo_ML_KEM_1024 => Kind_KEM,
         when Algo_Ed25519 | Algo_ML_DSA_65 | Algo_ML_DSA_87 |
              Algo_SLH_DSA_SHAKE_256f                          => Kind_Signature,
         when Algo_AES_256_GCM | Algo_ChaCha20_Poly1305        => Kind_AEAD);

end Aegis_Types;
