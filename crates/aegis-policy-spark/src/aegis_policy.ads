pragma SPARK_Mode (On);

with Aegis_Types; use Aegis_Types;

package Aegis_Policy with
   Pure
is

   ---------------------------------------------------------------------------
   --  Core Lattice, Diversity & RAM-Integrity Seal Predicates
   ---------------------------------------------------------------------------

   function Is_Valid_Transition
     (From_Status : Algo_Status;
      To_Status   : Algo_Status) return Boolean
   with
      Post =>
        Is_Valid_Transition'Result = (To_Status >= From_Status)
        and then (if From_Status in Compromised | Revoked then
                    (if Is_Valid_Transition'Result then
                       To_Status in Compromised | Revoked));

   function Is_Valid_Epoch_Update
     (Current_Epoch : Epoch_Type;
      New_Epoch     : Epoch_Type) return Boolean
   with
      Post => Is_Valid_Epoch_Update'Result = (New_Epoch >= Current_Epoch);

   function Check_Orthogonal_Pair
     (Fam_A  : Math_Family;
      Stat_A : Algo_Status;
      Fam_B  : Math_Family;
      Stat_B : Algo_Status) return Boolean
   with
      Post =>
        Check_Orthogonal_Pair'Result =
          (Fam_A /= Fam_B
           and then Stat_A = Active
           and then Stat_B = Active);

   --  Keyed SipHash-2-4 64-bit MAC over all security-critical fields of
   --  Policy_State using a 128-bit secret boot key (K0, K1) held outside
   --  Policy_State_C in OS-locked RAM. Without knowing (K0, K1), an attacker
   --  who patches Policy_State_C in RAM cannot forge a valid Guard_Seal.
   function Compute_Guard_Seal
     (K0              : Epoch_Type;
      K1              : Epoch_Type;
      Epoch           : Epoch_Type;
      Statuses        : Status_Table;
      Initialized     : Boolean;
      Integrity       : Integrity_Status;
      Baseline_Digest : Digest_32) return Epoch_Type;

   function Is_State_Seal_Valid
     (State : Policy_State;
      K0    : Epoch_Type;
      K1    : Epoch_Type) return Boolean
   is (State.Initialized
       and then State.Guard_Seal =
         Compute_Guard_Seal
           (K0,
            K1,
            State.Epoch,
            State.Statuses,
            State.Initialized,
            State.Integrity,
            State.Baseline_Digest));

   --  Constant-time-style full 32-byte digest comparison (no early exit).
   function Digests_Equal (A, B : Digest_32) return Boolean
   with
      Post => Digests_Equal'Result = (for all I in Digest_32'Range => A (I) = B (I));

   ---------------------------------------------------------------------------
   --  Ghost Specification Functions (for Formal Proofs)
   ---------------------------------------------------------------------------

   function All_Monotonic
     (Old_T : Status_Table;
      New_T : Status_Table) return Boolean
   is (for all A in Algo_Id => New_T (A) >= Old_T (A))
   with Ghost;

   function Absorbing_Compromised_Preserved
     (Old_T : Status_Table;
      New_T : Status_Table) return Boolean
   is (for all A in Algo_Id =>
         (if Old_T (A) in Compromised | Revoked then
            New_T (A) in Compromised | Revoked))
   with Ghost;

   function Orthogonal_Algos_Active
     (A1 : Algo_Id;
      A2 : Algo_Id;
      T  : Status_Table) return Boolean
   is (Family_Of (A1) /= Family_Of (A2)
       and then T (A1) = Active
       and then T (A2) = Active)
   with Ghost;

   function Suite_Has_Orthogonal_Diversity
     (Suite : Suite_Id;
      T     : Status_Table) return Boolean
   is (case Suite is
          when Suite_Web_KEM_Hybrid =>
            Orthogonal_Algos_Active (Algo_X25519, Algo_ML_KEM_768, T)
            and then T (Algo_ChaCha20_Poly1305) = Active,
          when Suite_Banking_KEM_Hybrid =>
            Orthogonal_Algos_Active (Algo_X25519, Algo_ML_KEM_1024, T)
            and then T (Algo_AES_256_GCM) = Active,
          when Suite_Web_Sig_Hybrid =>
            Orthogonal_Algos_Active (Algo_Ed25519, Algo_ML_DSA_65, T),
          when Suite_Banking_Sig_Hybrid =>
            Orthogonal_Algos_Active (Algo_Ed25519, Algo_ML_DSA_87, T),
          when Suite_Fallback_Sig_ECC_Hash =>
            Orthogonal_Algos_Active (Algo_Ed25519, Algo_SLH_DSA_SHAKE_256f, T),
          when Suite_Fallback_Sig_Lattice_Hash =>
            Orthogonal_Algos_Active (Algo_ML_DSA_87, Algo_SLH_DSA_SHAKE_256f, T),
          when Suite_None | Suite_Singularity_Sig_Hash_Only =>
            False)
   with Ghost;

   ---------------------------------------------------------------------------
   --  Policy State Machine & Runtime Integrity Execution Lock
   ---------------------------------------------------------------------------

   function Init_Default_State
     (K0 : Epoch_Type;
      K1 : Epoch_Type) return Policy_State
   with
      Post =>
        Init_Default_State'Result.Initialized
        and then Init_Default_State'Result.Epoch = 0
        and then Init_Default_State'Result.Integrity = Integrity_Verified
        and then Is_State_Seal_Valid (Init_Default_State'Result, K0, K1)
        and then (for all A in Algo_Id =>
                    Init_Default_State'Result.Statuses (A) = Active);

   procedure Arm_Integrity_Baseline
     (State           : in out Policy_State;
      K0              : Epoch_Type;
      K1              : Epoch_Type;
      Baseline_Digest : Digest_32;
      Env_Clean       : Boolean;
      Post_Passed     : Boolean;
      Result          : out Update_Result)
   with
      Post =>
        (if State'Old.Integrity = Integrity_Tampered then
           State.Integrity = Integrity_Tampered
           and then Result = Err_Tamper_Detected)
        and then
        (if Result = Update_Ok then
           State.Integrity = Integrity_Verified
           and then State.Baseline_Digest = Baseline_Digest
           and then Is_State_Seal_Valid (State, K0, K1));

   procedure Verify_Runtime_Integrity
     (State           : in out Policy_State;
      K0              : Epoch_Type;
      K1              : Epoch_Type;
      Measured_Digest : Digest_32;
      Env_Clean       : Boolean;
      Post_Passed     : Boolean;
      Result          : out Update_Result)
   with
      Post =>
        (if State'Old.Integrity = Integrity_Tampered then
           State.Integrity = Integrity_Tampered
           and then Result = Err_Tamper_Detected)
        and then
        (if not Env_Clean
           or else not Post_Passed
           or else not Digests_Equal (Measured_Digest, State'Old.Baseline_Digest)
           or else not Is_State_Seal_Valid (State'Old, K0, K1)
         then
           Result = Err_Tamper_Detected
           and then State.Integrity = Integrity_Tampered)
        and then
        (if Result = Update_Ok then
           State.Integrity = Integrity_Verified
           and then Is_State_Seal_Valid (State, K0, K1));

   procedure Apply_Algo_Update
     (State      : in out Policy_State;
      K0         : Epoch_Type;
      K1         : Epoch_Type;
      New_Epoch  : Epoch_Type;
      Algo       : Algo_Id;
      New_Status : Algo_Status;
      Result     : out Update_Result)
   with
      Post =>
        State.Epoch >= State.Epoch'Old
        and then All_Monotonic (State.Statuses'Old, State.Statuses)
        and then Absorbing_Compromised_Preserved
                   (State.Statuses'Old, State.Statuses)
        and then (if State'Old.Integrity = Integrity_Tampered then
                    State.Integrity = Integrity_Tampered
                    and then Result = Err_Tamper_Detected)
        and then (if Result = Update_Ok then
                    Is_State_Seal_Valid (State, K0, K1)
                    and then State.Epoch = New_Epoch
                    and then State.Statuses (Algo) = New_Status);

   procedure Apply_Snapshot
     (State        : in out Policy_State;
      K0           : Epoch_Type;
      K1           : Epoch_Type;
      New_Epoch    : Epoch_Type;
      New_Statuses : Status_Table;
      Result       : out Update_Result)
   with
      Post =>
        State.Epoch >= State.Epoch'Old
        and then All_Monotonic (State.Statuses'Old, State.Statuses)
        and then Absorbing_Compromised_Preserved
                   (State.Statuses'Old, State.Statuses)
        and then (if State'Old.Integrity = Integrity_Tampered then
                    State.Integrity = Integrity_Tampered
                    and then Result = Err_Tamper_Detected)
        and then (if Result = Update_Ok then
                    Is_State_Seal_Valid (State, K0, K1)
                    and then State.Epoch = New_Epoch
                    and then State.Statuses = New_Statuses);

   function Current_System_Mode
     (State : Policy_State;
      K0    : Epoch_Type;
      K1    : Epoch_Type) return System_Mode
   with
      Post =>
        (if not Is_State_Seal_Valid (State, K0, K1)
           or else State.Integrity /= Integrity_Verified
         then
           Current_System_Mode'Result = Mode_Halted_Fail_Closed);

   function Is_Suite_Authorized
     (State   : Policy_State;
      K0      : Epoch_Type;
      K1      : Epoch_Type;
      Profile : Security_Profile;
      Suite   : Suite_Id) return Boolean
   with
      Post =>
        (if not Is_State_Seal_Valid (State, K0, K1)
           or else State.Integrity /= Integrity_Verified
           or else Suite = Suite_None
         then
           not Is_Suite_Authorized'Result)
        and then
        (if Is_Suite_Authorized'Result
           and then Profile in Profile_Crypto_Web | Profile_Banking_Critical
         then
           Suite_Has_Orthogonal_Diversity (Suite, State.Statuses))
        and then
        (if Is_Suite_Authorized'Result
           and then Suite = Suite_Singularity_Sig_Hash_Only
         then
           Profile = Profile_Singularity_Emergency
           and then Current_System_Mode (State, K0, K1) = Mode_Singularity_Hash_Only
           and then State.Statuses (Algo_SLH_DSA_SHAKE_256f) = Active);

   function Select_Best_Sig_Suite
     (State   : Policy_State;
      K0      : Epoch_Type;
      K1      : Epoch_Type;
      Profile : Security_Profile) return Suite_Id
   with
      Post =>
        (if Select_Best_Sig_Suite'Result /= Suite_None then
           Is_Suite_Authorized (State, K0, K1, Profile, Select_Best_Sig_Suite'Result));

   function Select_Best_KEM_Suite
     (State   : Policy_State;
      K0      : Epoch_Type;
      K1      : Epoch_Type;
      Profile : Security_Profile) return Suite_Id
   with
      Post =>
        (if Select_Best_KEM_Suite'Result /= Suite_None then
           Is_Suite_Authorized (State, K0, K1, Profile, Select_Best_KEM_Suite'Result));

end Aegis_Policy;
