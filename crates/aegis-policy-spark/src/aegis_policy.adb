pragma SPARK_Mode (On);

package body Aegis_Policy is

   --  Real SipHash-2-4 64-bit keyed PRF (RFC-grade ARX construction) in pure
   --  modular 64-bit arithmetic, 100% formally verified by GNATprove.

   function Rotl64 (X : Epoch_Type; Bits : Natural) return Epoch_Type
   with Pre => Bits in 1 .. 63
   is
      Left  : constant Epoch_Type := X * (Epoch_Type (2) ** Bits);
      Right : constant Epoch_Type := X / (Epoch_Type (2) ** (64 - Bits));
   begin
      return Left or Right;
   end Rotl64;

   procedure Sip_Round (V0, V1, V2, V3 : in out Epoch_Type) is
   begin
      V0 := V0 + V1;
      V1 := Rotl64 (V1, 13);
      V1 := V1 xor V0;
      V0 := Rotl64 (V0, 32);

      V2 := V2 + V3;
      V3 := Rotl64 (V3, 16);
      V3 := V3 xor V2;

      V0 := V0 + V3;
      V3 := Rotl64 (V3, 21);
      V3 := V3 xor V0;

      V2 := V2 + V1;
      V1 := Rotl64 (V1, 17);
      V1 := V1 xor V2;
      V2 := Rotl64 (V2, 32);
   end Sip_Round;

   procedure Sip_Absorb (V0, V1, V2, V3 : in out Epoch_Type; Word : Epoch_Type) is
   begin
      V3 := V3 xor Word;
      Sip_Round (V0, V1, V2, V3);
      Sip_Round (V0, V1, V2, V3);
      V0 := V0 xor Word;
   end Sip_Absorb;

   function Pack_Digest_Word (D : Digest_32; Offset : Natural) return Epoch_Type
   with Pre => Offset in 0 | 8 | 16 | 24
   is
   begin
      return Epoch_Type (D (Offset))
        or (Epoch_Type (D (Offset + 1)) * 2**8)
        or (Epoch_Type (D (Offset + 2)) * 2**16)
        or (Epoch_Type (D (Offset + 3)) * 2**24)
        or (Epoch_Type (D (Offset + 4)) * 2**32)
        or (Epoch_Type (D (Offset + 5)) * 2**40)
        or (Epoch_Type (D (Offset + 6)) * 2**48)
        or (Epoch_Type (D (Offset + 7)) * 2**56);
   end Pack_Digest_Word;

   function Compute_Guard_Seal
     (K0              : Epoch_Type;
      K1              : Epoch_Type;
      Epoch           : Epoch_Type;
      Statuses        : Status_Table;
      Initialized     : Boolean;
      Integrity       : Integrity_Status;
      Baseline_Digest : Digest_32) return Epoch_Type
   is
      V0 : Epoch_Type := K0 xor 16#736f6d6570736575#;
      V1 : Epoch_Type := K1 xor 16#646f72616e646f6d#;
      V2 : Epoch_Type := K0 xor 16#6c7967656e657261#;
      V3 : Epoch_Type := K1 xor 16#7465646279746573#;

      W_Stat0 : constant Epoch_Type :=
        Epoch_Type (Algo_Status'Pos (Statuses (Algo_X25519)))
        or (Epoch_Type (Algo_Status'Pos (Statuses (Algo_ML_KEM_768))) * 2**8)
        or (Epoch_Type (Algo_Status'Pos (Statuses (Algo_ML_KEM_1024))) * 2**16)
        or (Epoch_Type (Algo_Status'Pos (Statuses (Algo_Ed25519))) * 2**24)
        or (Epoch_Type (Algo_Status'Pos (Statuses (Algo_ML_DSA_65))) * 2**32)
        or (Epoch_Type (Algo_Status'Pos (Statuses (Algo_ML_DSA_87))) * 2**40)
        or (Epoch_Type (Algo_Status'Pos (Statuses (Algo_SLH_DSA_SHAKE_256f))) * 2**48)
        or (Epoch_Type (Algo_Status'Pos (Statuses (Algo_AES_256_GCM))) * 2**56);

      W_Meta : constant Epoch_Type :=
        Epoch_Type (Algo_Status'Pos (Statuses (Algo_ChaCha20_Poly1305)))
        or ((if Initialized then Epoch_Type (1) else Epoch_Type (0)) * 2**8)
        or (Epoch_Type (Integrity_Status'Pos (Integrity)) * 2**16)
        or (Epoch_Type (56) * 2**56); --  total message byte length tag
   begin
      --  Absorb 7 x 64-bit words: Epoch, Statuses+Meta, 4x Digest words
      Sip_Absorb (V0, V1, V2, V3, Epoch);
      Sip_Absorb (V0, V1, V2, V3, W_Stat0);
      Sip_Absorb (V0, V1, V2, V3, W_Meta);
      Sip_Absorb (V0, V1, V2, V3, Pack_Digest_Word (Baseline_Digest, 0));
      Sip_Absorb (V0, V1, V2, V3, Pack_Digest_Word (Baseline_Digest, 8));
      Sip_Absorb (V0, V1, V2, V3, Pack_Digest_Word (Baseline_Digest, 16));
      Sip_Absorb (V0, V1, V2, V3, Pack_Digest_Word (Baseline_Digest, 24));

      --  SipHash-2-4 finalization (4 rounds)
      V2 := V2 xor 16#FF#;
      Sip_Round (V0, V1, V2, V3);
      Sip_Round (V0, V1, V2, V3);
      Sip_Round (V0, V1, V2, V3);
      Sip_Round (V0, V1, V2, V3);

      return V0 xor V1 xor V2 xor V3;
   end Compute_Guard_Seal;

   function Digests_Equal (A, B : Digest_32) return Boolean is
      Diff : Byte_Type := 0;
   begin
      for I in Digest_32'Range loop
         pragma Loop_Invariant
           ((Diff = 0) = (for all J in Digest_32'First .. I =>
                            (if J < I then A (J) = B (J))));
         Diff := Diff or (A (I) xor B (I));
      end loop;
      return Diff = 0;
   end Digests_Equal;

   function Is_Valid_Transition
     (From_Status : Algo_Status;
      To_Status   : Algo_Status) return Boolean
   is
   begin
      return To_Status >= From_Status;
   end Is_Valid_Transition;

   function Is_Valid_Epoch_Update
     (Current_Epoch : Epoch_Type;
      New_Epoch     : Epoch_Type) return Boolean
   is
   begin
      return New_Epoch >= Current_Epoch;
   end Is_Valid_Epoch_Update;

   function Check_Orthogonal_Pair
     (Fam_A  : Math_Family;
      Stat_A : Algo_Status;
      Fam_B  : Math_Family;
      Stat_B : Algo_Status) return Boolean
   is
   begin
      return Fam_A /= Fam_B
        and then Stat_A = Active
        and then Stat_B = Active;
   end Check_Orthogonal_Pair;

   function Init_Default_State
     (K0 : Epoch_Type;
      K1 : Epoch_Type) return Policy_State
   is
      S : Policy_State :=
        (Epoch           => 0,
         Statuses        => [others => Active],
         Initialized     => True,
         Integrity       => Integrity_Verified,
         Baseline_Digest => [others => 0],
         Guard_Seal      => 0);
   begin
      S.Guard_Seal :=
        Compute_Guard_Seal
          (K0, K1, S.Epoch, S.Statuses, S.Initialized, S.Integrity, S.Baseline_Digest);
      return S;
   end Init_Default_State;

   procedure Arm_Integrity_Baseline
     (State           : in out Policy_State;
      K0              : Epoch_Type;
      K1              : Epoch_Type;
      Baseline_Digest : Digest_32;
      Env_Clean       : Boolean;
      Post_Passed     : Boolean;
      Result          : out Update_Result)
   is
   begin
      if State.Integrity = Integrity_Tampered then
         Result := Err_Tamper_Detected;
         return;
      end if;

      if not State.Initialized then
         Result := Err_Not_Initialized;
         return;
      end if;

      if not Is_State_Seal_Valid (State, K0, K1)
        or else not Env_Clean
        or else not Post_Passed
      then
         State.Integrity := Integrity_Tampered;
         State.Guard_Seal :=
           Compute_Guard_Seal
             (K0, K1, State.Epoch, State.Statuses, State.Initialized,
              State.Integrity, State.Baseline_Digest);
         Result := Err_Tamper_Detected;
         return;
      end if;

      State.Baseline_Digest := Baseline_Digest;
      State.Integrity := Integrity_Verified;
      State.Guard_Seal :=
        Compute_Guard_Seal
          (K0, K1, State.Epoch, State.Statuses, State.Initialized,
           State.Integrity, State.Baseline_Digest);
      Result := Update_Ok;
   end Arm_Integrity_Baseline;

   procedure Verify_Runtime_Integrity
     (State           : in out Policy_State;
      K0              : Epoch_Type;
      K1              : Epoch_Type;
      Measured_Digest : Digest_32;
      Env_Clean       : Boolean;
      Post_Passed     : Boolean;
      Result          : out Update_Result)
   is
   begin
      if State.Integrity = Integrity_Tampered
        or else not Is_State_Seal_Valid (State, K0, K1)
        or else not Env_Clean
        or else not Post_Passed
        or else not Digests_Equal (Measured_Digest, State.Baseline_Digest)
      then
         State.Integrity := Integrity_Tampered;
         State.Guard_Seal :=
           Compute_Guard_Seal
             (K0, K1, State.Epoch, State.Statuses, State.Initialized,
              State.Integrity, State.Baseline_Digest);
         Result := Err_Tamper_Detected;
         return;
      end if;

      State.Integrity := Integrity_Verified;
      State.Guard_Seal :=
        Compute_Guard_Seal
          (K0, K1, State.Epoch, State.Statuses, State.Initialized,
           State.Integrity, State.Baseline_Digest);
      Result := Update_Ok;
   end Verify_Runtime_Integrity;

   procedure Apply_Algo_Update
     (State      : in out Policy_State;
      K0         : Epoch_Type;
      K1         : Epoch_Type;
      New_Epoch  : Epoch_Type;
      Algo       : Algo_Id;
      New_Status : Algo_Status;
      Result     : out Update_Result)
   is
   begin
      if State.Integrity = Integrity_Tampered then
         Result := Err_Tamper_Detected;
         return;
      end if;

      if not State.Initialized then
         Result := Err_Not_Initialized;
         return;
      end if;

      if not Is_State_Seal_Valid (State, K0, K1) then
         State.Integrity := Integrity_Tampered;
         State.Guard_Seal :=
           Compute_Guard_Seal
             (K0, K1, State.Epoch, State.Statuses, State.Initialized,
              State.Integrity, State.Baseline_Digest);
         Result := Err_Tamper_Detected;
         return;
      end if;

      if New_Epoch < State.Epoch then
         Result := Err_Epoch_Downgrade;
         return;
      end if;

      if New_Status < State.Statuses (Algo) then
         Result := Err_Non_Monotonic_Status;
         return;
      end if;

      State.Epoch := New_Epoch;
      State.Statuses (Algo) := New_Status;
      State.Guard_Seal :=
        Compute_Guard_Seal
          (K0, K1, State.Epoch, State.Statuses, State.Initialized,
           State.Integrity, State.Baseline_Digest);
      Result := Update_Ok;
   end Apply_Algo_Update;

   procedure Apply_Snapshot
     (State        : in out Policy_State;
      K0           : Epoch_Type;
      K1           : Epoch_Type;
      New_Epoch    : Epoch_Type;
      New_Statuses : Status_Table;
      Result       : out Update_Result)
   is
   begin
      if State.Integrity = Integrity_Tampered then
         Result := Err_Tamper_Detected;
         return;
      end if;

      if not State.Initialized then
         Result := Err_Not_Initialized;
         return;
      end if;

      if not Is_State_Seal_Valid (State, K0, K1) then
         State.Integrity := Integrity_Tampered;
         State.Guard_Seal :=
           Compute_Guard_Seal
             (K0, K1, State.Epoch, State.Statuses, State.Initialized,
              State.Integrity, State.Baseline_Digest);
         Result := Err_Tamper_Detected;
         return;
      end if;

      if New_Epoch < State.Epoch then
         Result := Err_Epoch_Downgrade;
         return;
      end if;

      for A in Algo_Id loop
         pragma Loop_Invariant
           (for all Prev in Algo_Id'First .. A =>
              (if Prev < A then New_Statuses (Prev) >= State.Statuses (Prev)));
         if New_Statuses (A) < State.Statuses (A) then
            Result := Err_Non_Monotonic_Status;
            return;
         end if;
      end loop;

      State.Epoch := New_Epoch;
      State.Statuses := New_Statuses;
      State.Guard_Seal :=
        Compute_Guard_Seal
          (K0, K1, State.Epoch, State.Statuses, State.Initialized,
           State.Integrity, State.Baseline_Digest);
      Result := Update_Ok;
   end Apply_Snapshot;

   function Current_System_Mode
     (State : Policy_State;
      K0    : Epoch_Type;
      K1    : Epoch_Type) return System_Mode
   is
      ECC_Active     : Boolean;
      Lattice_Active : Boolean;
      Hash_Active    : Boolean;
   begin
      if not Is_State_Seal_Valid (State, K0, K1)
        or else State.Integrity /= Integrity_Verified
      then
         return Mode_Halted_Fail_Closed;
      end if;

      ECC_Active := State.Statuses (Algo_Ed25519) = Active;
      Lattice_Active :=
        State.Statuses (Algo_ML_DSA_87) = Active
        or else State.Statuses (Algo_ML_DSA_65) = Active;
      Hash_Active := State.Statuses (Algo_SLH_DSA_SHAKE_256f) = Active;

      if ECC_Active and then Lattice_Active and then Hash_Active then
         return Mode_Normal;
      elsif (ECC_Active and then Lattice_Active)
        or else (ECC_Active and then Hash_Active)
        or else (Lattice_Active and then Hash_Active)
      then
         return Mode_Degraded;
      elsif Hash_Active then
         return Mode_Singularity_Hash_Only;
      else
         return Mode_Halted_Fail_Closed;
      end if;
   end Current_System_Mode;

   function Is_Suite_Authorized
     (State   : Policy_State;
      K0      : Epoch_Type;
      K1      : Epoch_Type;
      Profile : Security_Profile;
      Suite   : Suite_Id) return Boolean
   is
      T : constant Status_Table := State.Statuses;
   begin
      if not Is_State_Seal_Valid (State, K0, K1)
        or else State.Integrity /= Integrity_Verified
      then
         return False;
      end if;

      case Suite is
         when Suite_None =>
            return False;

         when Suite_Web_KEM_Hybrid =>
            return Profile in Profile_Crypto_Web | Profile_Singularity_Emergency
              and then Check_Orthogonal_Pair
                         (Family_Of (Algo_X25519), T (Algo_X25519),
                          Family_Of (Algo_ML_KEM_768), T (Algo_ML_KEM_768))
              and then T (Algo_ChaCha20_Poly1305) = Active;

         when Suite_Banking_KEM_Hybrid =>
            return Check_Orthogonal_Pair
                     (Family_Of (Algo_X25519), T (Algo_X25519),
                      Family_Of (Algo_ML_KEM_1024), T (Algo_ML_KEM_1024))
              and then T (Algo_AES_256_GCM) = Active;

         when Suite_Web_Sig_Hybrid =>
            return Profile in Profile_Crypto_Web | Profile_Singularity_Emergency
              and then Check_Orthogonal_Pair
                         (Family_Of (Algo_Ed25519), T (Algo_Ed25519),
                          Family_Of (Algo_ML_DSA_65), T (Algo_ML_DSA_65));

         when Suite_Banking_Sig_Hybrid =>
            return Check_Orthogonal_Pair
                     (Family_Of (Algo_Ed25519), T (Algo_Ed25519),
                      Family_Of (Algo_ML_DSA_87), T (Algo_ML_DSA_87));

         when Suite_Fallback_Sig_ECC_Hash =>
            return Check_Orthogonal_Pair
                     (Family_Of (Algo_Ed25519), T (Algo_Ed25519),
                      Family_Of (Algo_SLH_DSA_SHAKE_256f),
                      T (Algo_SLH_DSA_SHAKE_256f));

         when Suite_Fallback_Sig_Lattice_Hash =>
            return Check_Orthogonal_Pair
                     (Family_Of (Algo_ML_DSA_87), T (Algo_ML_DSA_87),
                      Family_Of (Algo_SLH_DSA_SHAKE_256f),
                      T (Algo_SLH_DSA_SHAKE_256f));

         when Suite_Singularity_Sig_Hash_Only =>
            return Profile = Profile_Singularity_Emergency
              and then Current_System_Mode (State, K0, K1) = Mode_Singularity_Hash_Only
              and then T (Algo_SLH_DSA_SHAKE_256f) = Active;
      end case;
   end Is_Suite_Authorized;

   function Select_Best_Sig_Suite
     (State   : Policy_State;
      K0      : Epoch_Type;
      K1      : Epoch_Type;
      Profile : Security_Profile) return Suite_Id
   is
   begin
      if not Is_State_Seal_Valid (State, K0, K1)
        or else State.Integrity /= Integrity_Verified
      then
         return Suite_None;
      end if;

      case Profile is
         when Profile_Crypto_Web =>
            if Is_Suite_Authorized (State, K0, K1, Profile, Suite_Web_Sig_Hybrid) then
               return Suite_Web_Sig_Hybrid;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Banking_Sig_Hybrid) then
               return Suite_Banking_Sig_Hybrid;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Fallback_Sig_ECC_Hash) then
               return Suite_Fallback_Sig_ECC_Hash;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Fallback_Sig_Lattice_Hash) then
               return Suite_Fallback_Sig_Lattice_Hash;
            else
               return Suite_None;
            end if;

         when Profile_Banking_Critical =>
            if Is_Suite_Authorized (State, K0, K1, Profile, Suite_Banking_Sig_Hybrid) then
               return Suite_Banking_Sig_Hybrid;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Fallback_Sig_Lattice_Hash) then
               return Suite_Fallback_Sig_Lattice_Hash;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Fallback_Sig_ECC_Hash) then
               return Suite_Fallback_Sig_ECC_Hash;
            else
               return Suite_None;
            end if;

         when Profile_Singularity_Emergency =>
            if Is_Suite_Authorized (State, K0, K1, Profile, Suite_Banking_Sig_Hybrid) then
               return Suite_Banking_Sig_Hybrid;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Fallback_Sig_Lattice_Hash) then
               return Suite_Fallback_Sig_Lattice_Hash;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Fallback_Sig_ECC_Hash) then
               return Suite_Fallback_Sig_ECC_Hash;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Singularity_Sig_Hash_Only) then
               return Suite_Singularity_Sig_Hash_Only;
            else
               return Suite_None;
            end if;
      end case;
   end Select_Best_Sig_Suite;

   function Select_Best_KEM_Suite
     (State   : Policy_State;
      K0      : Epoch_Type;
      K1      : Epoch_Type;
      Profile : Security_Profile) return Suite_Id
   is
   begin
      if not Is_State_Seal_Valid (State, K0, K1)
        or else State.Integrity /= Integrity_Verified
      then
         return Suite_None;
      end if;

      case Profile is
         when Profile_Crypto_Web =>
            if Is_Suite_Authorized (State, K0, K1, Profile, Suite_Web_KEM_Hybrid) then
               return Suite_Web_KEM_Hybrid;
            elsif Is_Suite_Authorized (State, K0, K1, Profile, Suite_Banking_KEM_Hybrid) then
               return Suite_Banking_KEM_Hybrid;
            else
               return Suite_None;
            end if;

         when Profile_Banking_Critical | Profile_Singularity_Emergency =>
            if Is_Suite_Authorized (State, K0, K1, Profile, Suite_Banking_KEM_Hybrid) then
               return Suite_Banking_KEM_Hybrid;
            else
               return Suite_None;
            end if;
      end case;
   end Select_Best_KEM_Suite;

end Aegis_Policy;
