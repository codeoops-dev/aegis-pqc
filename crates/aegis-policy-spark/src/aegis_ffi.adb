pragma SPARK_Mode (On);

with Aegis_Types;  use Aegis_Types;
with Aegis_Policy; use Aegis_Policy;

package body Aegis_FFI is

   type Decoded_Status is record
      Valid : Boolean;
      Value : Algo_Status;
   end record;

   type Decoded_Integrity is record
      Valid : Boolean;
      Value : Integrity_Status;
   end record;

   type Decoded_Family is record
      Valid : Boolean;
      Value : Math_Family;
   end record;

   type Decoded_Algo is record
      Valid : Boolean;
      Value : Algo_Id;
   end record;

   type Decoded_Profile is record
      Valid : Boolean;
      Value : Security_Profile;
   end record;

   type Decoded_Suite is record
      Valid : Boolean;
      Value : Suite_Id;
   end record;

   type Decoded_Table is record
      Valid : Boolean;
      Value : Status_Table;
   end record;

   type Decoded_State is record
      Valid : Boolean;
      Value : Policy_State;
   end record;

   function Decode_Status (Raw : unsigned_char) return Decoded_Status is
   begin
      case Raw is
         when 0      => return (Valid => True,  Value => Active);
         when 1      => return (Valid => True,  Value => Deprecated);
         when 2      => return (Valid => True,  Value => Compromised);
         when 3      => return (Valid => True,  Value => Revoked);
         when others => return (Valid => False, Value => Revoked);
      end case;
   end Decode_Status;

   function Encode_Status (S : Algo_Status) return unsigned_char
   with Post => Encode_Status'Result <= 3
   is
   begin
      case S is
         when Active      => return 0;
         when Deprecated  => return 1;
         when Compromised => return 2;
         when Revoked     => return 3;
      end case;
   end Encode_Status;

   function Decode_Integrity (Raw : unsigned_char) return Decoded_Integrity is
   begin
      case Raw is
         when 0      => return (Valid => True,  Value => Integrity_Unverified);
         when 1      => return (Valid => True,  Value => Integrity_Verified);
         when 2      => return (Valid => True,  Value => Integrity_Tampered);
         when others => return (Valid => False, Value => Integrity_Tampered);
      end case;
   end Decode_Integrity;

   function Encode_Integrity (I : Integrity_Status) return unsigned_char
   with Post =>
     Encode_Integrity'Result <= 2
     and then (if I = Integrity_Verified then Encode_Integrity'Result = 1)
   is
   begin
      case I is
         when Integrity_Unverified => return 0;
         when Integrity_Verified   => return 1;
         when Integrity_Tampered   => return 2;
      end case;
   end Encode_Integrity;

   function Decode_Family (Raw : unsigned_char) return Decoded_Family is
   begin
      case Raw is
         when 0      => return (Valid => True,  Value => Classical_ECC);
         when 1      => return (Valid => True,  Value => Lattice_ML);
         when 2      => return (Valid => True,  Value => Hash_SLH);
         when 3      => return (Valid => True,  Value => Symmetric_AEAD);
         when others => return (Valid => False, Value => Classical_ECC);
      end case;
   end Decode_Family;

   function Decode_Algo (Raw : unsigned_char) return Decoded_Algo is
   begin
      case Raw is
         when 0      => return (Valid => True,  Value => Algo_X25519);
         when 1      => return (Valid => True,  Value => Algo_ML_KEM_768);
         when 2      => return (Valid => True,  Value => Algo_ML_KEM_1024);
         when 3      => return (Valid => True,  Value => Algo_Ed25519);
         when 4      => return (Valid => True,  Value => Algo_ML_DSA_65);
         when 5      => return (Valid => True,  Value => Algo_ML_DSA_87);
         when 6      => return (Valid => True,  Value => Algo_SLH_DSA_SHAKE_256f);
         when 7      => return (Valid => True,  Value => Algo_AES_256_GCM);
         when 8      => return (Valid => True,  Value => Algo_ChaCha20_Poly1305);
         when others => return (Valid => False, Value => Algo_X25519);
      end case;
   end Decode_Algo;

   function Decode_Profile (Raw : unsigned_char) return Decoded_Profile is
   begin
      case Raw is
         when 0      => return (Valid => True,  Value => Profile_Crypto_Web);
         when 1      => return (Valid => True,  Value => Profile_Banking_Critical);
         when 2      => return (Valid => True,  Value => Profile_Singularity_Emergency);
         when others => return (Valid => False, Value => Profile_Banking_Critical);
      end case;
   end Decode_Profile;

   function Decode_Suite (Raw : unsigned_char) return Decoded_Suite is
   begin
      case Raw is
         when 0      => return (Valid => True,  Value => Suite_None);
         when 1      => return (Valid => True,  Value => Suite_Web_KEM_Hybrid);
         when 2      => return (Valid => True,  Value => Suite_Banking_KEM_Hybrid);
         when 3      => return (Valid => True,  Value => Suite_Web_Sig_Hybrid);
         when 4      => return (Valid => True,  Value => Suite_Banking_Sig_Hybrid);
         when 5      => return (Valid => True,  Value => Suite_Fallback_Sig_ECC_Hash);
         when 6      => return (Valid => True,  Value => Suite_Fallback_Sig_Lattice_Hash);
         when 7      => return (Valid => True,  Value => Suite_Singularity_Sig_Hash_Only);
         when others => return (Valid => False, Value => Suite_None);
      end case;
   end Decode_Suite;

   function Encode_Suite (S : Suite_Id) return unsigned_char
   with Post => Encode_Suite'Result <= 7
   is
   begin
      case S is
         when Suite_None                      => return 0;
         when Suite_Web_KEM_Hybrid            => return 1;
         when Suite_Banking_KEM_Hybrid        => return 2;
         when Suite_Web_Sig_Hybrid            => return 3;
         when Suite_Banking_Sig_Hybrid        => return 4;
         when Suite_Fallback_Sig_ECC_Hash     => return 5;
         when Suite_Fallback_Sig_Lattice_Hash => return 6;
         when Suite_Singularity_Sig_Hash_Only => return 7;
      end case;
   end Encode_Suite;

   function Encode_Mode (M : System_Mode) return unsigned_char
   with Post => Encode_Mode'Result <= 3
   is
   begin
      case M is
         when Mode_Normal                => return 0;
         when Mode_Degraded              => return 1;
         when Mode_Singularity_Hash_Only => return 2;
         when Mode_Halted_Fail_Closed    => return 3;
      end case;
   end Encode_Mode;

   function Encode_Result (R : Update_Result) return unsigned_char
   with Post => Encode_Result'Result <= 5
   is
   begin
      case R is
         when Update_Ok                => return 0;
         when Err_Epoch_Downgrade      => return 1;
         when Err_Non_Monotonic_Status => return 2;
         when Err_Invalid_Input        => return 3;
         when Err_Not_Initialized      => return 4;
         when Err_Tamper_Detected      => return 5;
      end case;
   end Encode_Result;

   function Decode_Digest (Raw : Raw_Digest_32) return Digest_32 is
     ([for I in Digest_32'Range => Byte_Type (Raw (I))]);

   function Encode_Digest (D : Digest_32) return Raw_Digest_32 is
     ([for I in Digest_32'Range => unsigned_char (D (I))]);

   function Decode_Table (Raw : Raw_Status_Array) return Decoded_Table is
      T   : Status_Table := [others => Revoked];
      D   : Decoded_Status;
      Idx : Natural := 0;
   begin
      for A in Algo_Id loop
         pragma Loop_Invariant (Idx = Algo_Id'Pos (A));
         D := Decode_Status (Raw (Idx));
         if not D.Valid then
            return (Valid => False, Value => T);
         end if;
         T (A) := D.Value;
         Idx := Idx + 1;
      end loop;
      return (Valid => True, Value => T);
   end Decode_Table;

   function Encode_Table (T : Status_Table) return Raw_Status_Array is
      Raw : Raw_Status_Array := [others => 3];
      Idx : Natural := 0;
   begin
      for A in Algo_Id loop
         pragma Loop_Invariant (Idx = Algo_Id'Pos (A));
         Raw (Idx) := Encode_Status (T (A));
         Idx := Idx + 1;
      end loop;
      return Raw;
   end Encode_Table;

   function Decode_State (Raw : Policy_State_C) return Decoded_State is
      T_D       : constant Decoded_Table := Decode_Table (Raw.Statuses);
      I_D       : constant Decoded_Integrity := Decode_Integrity (Raw.Integrity);
      Init_Flag : Boolean;
      Invalid_S : constant Policy_State :=
        (Epoch           => 0,
         Statuses        => [others => Revoked],
         Initialized     => False,
         Integrity       => Integrity_Tampered,
         Baseline_Digest => [others => 0],
         Guard_Seal      => 0);
   begin
      if Raw.Initialized = 0 then
         Init_Flag := False;
      elsif Raw.Initialized = 1 then
         Init_Flag := True;
      else
         return (Valid => False, Value => Invalid_S);
      end if;

      if not T_D.Valid or else not I_D.Valid then
         return (Valid => False, Value => Invalid_S);
      end if;

      return (Valid => True,
              Value => (Epoch           => Epoch_Type (Raw.Epoch),
                        Statuses        => T_D.Value,
                        Initialized     => Init_Flag,
                        Integrity       => I_D.Value,
                        Baseline_Digest => Decode_Digest (Raw.Baseline_Digest),
                        Guard_Seal      => Epoch_Type (Raw.Guard_Seal)));
   end Decode_State;

   function Encode_State (S : Policy_State) return Policy_State_C
   with Post =>
     Encode_State'Result.Epoch = Unsigned_64 (S.Epoch)
     and then Encode_State'Result.Initialized = (if S.Initialized then 1 else 0)
     and then Encode_State'Result.Integrity = Encode_Integrity (S.Integrity)
   is
   begin
      return (Epoch           => Unsigned_64 (S.Epoch),
              Guard_Seal      => Unsigned_64 (S.Guard_Seal),
              Statuses        => Encode_Table (S.Statuses),
              Initialized     => (if S.Initialized then 1 else 0),
              Integrity       => Encode_Integrity (S.Integrity),
              Baseline_Digest => Encode_Digest (S.Baseline_Digest));
   end Encode_State;

   ---------------------------------------------------------------------------
   --  Exported C-ABI Entry Points (ABI v4 — Keyed SipHash-2-4 RAM Guard_Seal)
   ---------------------------------------------------------------------------

   function ABI_Version return unsigned is
   begin
      return 4;
   end ABI_Version;

   procedure Policy_Init
     (State : out Policy_State_C;
      K0    : Unsigned_64;
      K1    : Unsigned_64)
   is
      S : constant Policy_State :=
        Init_Default_State (Epoch_Type (K0), Epoch_Type (K1));
   begin
      State := Encode_State (S);
   end Policy_Init;

   procedure Policy_Arm_Integrity
     (State           : in out Policy_State_C;
      K0              : Unsigned_64;
      K1              : Unsigned_64;
      Baseline_Digest : Raw_Digest_32;
      Env_Clean       : unsigned_char;
      Post_Passed     : unsigned_char;
      Result          : out unsigned_char)
   is
      S_D : Decoded_State := Decode_State (State);
      Res : Update_Result;
   begin
      if not S_D.Valid then
         State.Integrity := Encode_Integrity (Integrity_Tampered);
         Result := Encode_Result (Err_Tamper_Detected);
         return;
      end if;

      Arm_Integrity_Baseline
        (State           => S_D.Value,
         K0              => Epoch_Type (K0),
         K1              => Epoch_Type (K1),
         Baseline_Digest => Decode_Digest (Baseline_Digest),
         Env_Clean       => Env_Clean = 1,
         Post_Passed     => Post_Passed = 1,
         Result          => Res);

      State := Encode_State (S_D.Value);
      Result := Encode_Result (Res);
   end Policy_Arm_Integrity;

   procedure Policy_Verify_Integrity
     (State           : in out Policy_State_C;
      K0              : Unsigned_64;
      K1              : Unsigned_64;
      Measured_Digest : Raw_Digest_32;
      Env_Clean       : unsigned_char;
      Post_Passed     : unsigned_char;
      Result          : out unsigned_char)
   is
      S_D : Decoded_State := Decode_State (State);
      Res : Update_Result;
   begin
      if not S_D.Valid then
         State.Integrity := Encode_Integrity (Integrity_Tampered);
         Result := Encode_Result (Err_Tamper_Detected);
         return;
      end if;

      Verify_Runtime_Integrity
        (State           => S_D.Value,
         K0              => Epoch_Type (K0),
         K1              => Epoch_Type (K1),
         Measured_Digest => Decode_Digest (Measured_Digest),
         Env_Clean       => Env_Clean = 1,
         Post_Passed     => Post_Passed = 1,
         Result          => Res);

      State := Encode_State (S_D.Value);
      Result := Encode_Result (Res);
   end Policy_Verify_Integrity;

   function Policy_Integrity_Status
     (State : Policy_State_C;
      K0    : Unsigned_64;
      K1    : Unsigned_64) return unsigned_char
   is
      S_D : constant Decoded_State := Decode_State (State);
   begin
      if not S_D.Valid
        or else not Is_State_Seal_Valid (S_D.Value, Epoch_Type (K0), Epoch_Type (K1))
      then
         return Encode_Integrity (Integrity_Tampered);
      end if;
      return Encode_Integrity (S_D.Value.Integrity);
   end Policy_Integrity_Status;

   procedure Policy_Apply_Update
     (State          : in out Policy_State_C;
      K0             : Unsigned_64;
      K1             : Unsigned_64;
      New_Epoch      : Unsigned_64;
      Algo_Raw       : unsigned_char;
      New_Status_Raw : unsigned_char;
      Result         : out unsigned_char)
   is
      S_D  : Decoded_State := Decode_State (State);
      A_D  : constant Decoded_Algo := Decode_Algo (Algo_Raw);
      St_D : constant Decoded_Status := Decode_Status (New_Status_Raw);
      Res  : Update_Result;
   begin
      if not (S_D.Valid and then A_D.Valid and then St_D.Valid) then
         Result := Encode_Result (Err_Invalid_Input);
         return;
      end if;

      Apply_Algo_Update
        (State      => S_D.Value,
         K0         => Epoch_Type (K0),
         K1         => Epoch_Type (K1),
         New_Epoch  => Epoch_Type (New_Epoch),
         Algo       => A_D.Value,
         New_Status => St_D.Value,
         Result     => Res);

      if Res = Update_Ok or else Res = Err_Tamper_Detected then
         State := Encode_State (S_D.Value);
      end if;

      Result := Encode_Result (Res);
   end Policy_Apply_Update;

   procedure Policy_Apply_Snapshot
     (State        : in out Policy_State_C;
      K0           : Unsigned_64;
      K1           : Unsigned_64;
      New_Epoch    : Unsigned_64;
      New_Statuses : Raw_Status_Array;
      Result       : out unsigned_char)
   is
      S_D : Decoded_State := Decode_State (State);
      T_D : constant Decoded_Table := Decode_Table (New_Statuses);
      Res : Update_Result;
   begin
      if not (S_D.Valid and then T_D.Valid) then
         Result := Encode_Result (Err_Invalid_Input);
         return;
      end if;

      Apply_Snapshot
        (State        => S_D.Value,
         K0           => Epoch_Type (K0),
         K1           => Epoch_Type (K1),
         New_Epoch    => Epoch_Type (New_Epoch),
         New_Statuses => T_D.Value,
         Result       => Res);

      if Res = Update_Ok or else Res = Err_Tamper_Detected then
         State := Encode_State (S_D.Value);
      end if;

      Result := Encode_Result (Res);
   end Policy_Apply_Snapshot;

   function Policy_System_Mode
     (State : Policy_State_C;
      K0    : Unsigned_64;
      K1    : Unsigned_64) return unsigned_char
   is
      S_D : constant Decoded_State := Decode_State (State);
   begin
      if not S_D.Valid then
         return Encode_Mode (Mode_Halted_Fail_Closed);
      end if;
      return Encode_Mode (Current_System_Mode (S_D.Value, Epoch_Type (K0), Epoch_Type (K1)));
   end Policy_System_Mode;

   function Policy_Is_Suite_Authorized
     (State       : Policy_State_C;
      K0          : Unsigned_64;
      K1          : Unsigned_64;
      Profile_Raw : unsigned_char;
      Suite_Raw   : unsigned_char) return unsigned_char
   is
      S_D  : constant Decoded_State := Decode_State (State);
      P_D  : constant Decoded_Profile := Decode_Profile (Profile_Raw);
      Su_D : constant Decoded_Suite := Decode_Suite (Suite_Raw);
   begin
      if not (S_D.Valid and then P_D.Valid and then Su_D.Valid) then
         return 0;
      end if;

      if Is_Suite_Authorized (S_D.Value, Epoch_Type (K0), Epoch_Type (K1), P_D.Value, Su_D.Value) then
         return 1;
      else
         return 0;
      end if;
   end Policy_Is_Suite_Authorized;

   function Policy_Select_Sig_Suite
     (State       : Policy_State_C;
      K0          : Unsigned_64;
      K1          : Unsigned_64;
      Profile_Raw : unsigned_char) return unsigned_char
   is
      S_D : constant Decoded_State := Decode_State (State);
      P_D : constant Decoded_Profile := Decode_Profile (Profile_Raw);
   begin
      if not (S_D.Valid and then P_D.Valid) then
         return Encode_Suite (Suite_None);
      end if;
      return Encode_Suite (Select_Best_Sig_Suite (S_D.Value, Epoch_Type (K0), Epoch_Type (K1), P_D.Value));
   end Policy_Select_Sig_Suite;

   function Policy_Select_KEM_Suite
     (State       : Policy_State_C;
      K0          : Unsigned_64;
      K1          : Unsigned_64;
      Profile_Raw : unsigned_char) return unsigned_char
   is
      S_D : constant Decoded_State := Decode_State (State);
      P_D : constant Decoded_Profile := Decode_Profile (Profile_Raw);
   begin
      if not (S_D.Valid and then P_D.Valid) then
         return Encode_Suite (Suite_None);
      end if;
      return Encode_Suite (Select_Best_KEM_Suite (S_D.Value, Epoch_Type (K0), Epoch_Type (K1), P_D.Value));
   end Policy_Select_KEM_Suite;

   function Check_Transition
     (From_Raw : unsigned_char;
      To_Raw   : unsigned_char) return unsigned_char
   is
      From_D : constant Decoded_Status := Decode_Status (From_Raw);
      To_D   : constant Decoded_Status := Decode_Status (To_Raw);
   begin
      if not From_D.Valid or else not To_D.Valid then
         return 0;
      end if;

      if Is_Valid_Transition (From_D.Value, To_D.Value) then
         return 1;
      else
         return 0;
      end if;
   end Check_Transition;

   function Check_Orthogonal_Pair
     (Fam_A_Raw  : unsigned_char;
      Stat_A_Raw : unsigned_char;
      Fam_B_Raw  : unsigned_char;
      Stat_B_Raw : unsigned_char) return unsigned_char
   is
      Fam_A  : constant Decoded_Family := Decode_Family (Fam_A_Raw);
      Stat_A : constant Decoded_Status := Decode_Status (Stat_A_Raw);
      Fam_B  : constant Decoded_Family := Decode_Family (Fam_B_Raw);
      Stat_B : constant Decoded_Status := Decode_Status (Stat_B_Raw);
   begin
      if not (Fam_A.Valid and then Stat_A.Valid
              and then Fam_B.Valid and then Stat_B.Valid)
      then
         return 0;
      end if;

      if Aegis_Policy.Check_Orthogonal_Pair
           (Fam_A.Value, Stat_A.Value, Fam_B.Value, Stat_B.Value)
      then
         return 1;
      else
         return 0;
      end if;
   end Check_Orthogonal_Pair;

end Aegis_FFI;
