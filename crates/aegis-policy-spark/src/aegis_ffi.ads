pragma SPARK_Mode (On);

with Interfaces;   use Interfaces;
with Interfaces.C; use Interfaces.C;

package Aegis_FFI with
   Pure
is

   --  Pure C-ABI boundary (ABI v4): fixed-width integer types only, zero heap
   --  allocation, keyed SipHash-2-4 RAM Guard_Seal (with 128-bit boot key
   --  K0/K1 held outside Policy_State_C), and permanent Integrity_Tampered latch.

   type Raw_Status_Array is array (0 .. 8) of unsigned_char
   with Convention => C;

   type Raw_Digest_32 is array (0 .. 31) of unsigned_char
   with Convention => C;

   type Policy_State_C is record
      Epoch           : Unsigned_64;
      Guard_Seal      : Unsigned_64;
      Statuses        : Raw_Status_Array;
      Initialized     : unsigned_char;
      Integrity       : unsigned_char;
      Baseline_Digest : Raw_Digest_32;
   end record
   with Convention => C;

   function ABI_Version return unsigned
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_abi_version",
      Post          => ABI_Version'Result = 4;

   procedure Policy_Init
     (State : out Policy_State_C;
      K0    : Unsigned_64;
      K1    : Unsigned_64)
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_init",
      Post          =>
        State.Epoch = 0
        and then State.Initialized = 1
        and then State.Integrity = 1;

   procedure Policy_Arm_Integrity
     (State           : in out Policy_State_C;
      K0              : Unsigned_64;
      K1              : Unsigned_64;
      Baseline_Digest : Raw_Digest_32;
      Env_Clean       : unsigned_char;
      Post_Passed     : unsigned_char;
      Result          : out unsigned_char)
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_arm_integrity",
      Post          => Result <= 5;

   procedure Policy_Verify_Integrity
     (State           : in out Policy_State_C;
      K0              : Unsigned_64;
      K1              : Unsigned_64;
      Measured_Digest : Raw_Digest_32;
      Env_Clean       : unsigned_char;
      Post_Passed     : unsigned_char;
      Result          : out unsigned_char)
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_verify_integrity",
      Post          => Result <= 5;

   function Policy_Integrity_Status
     (State : Policy_State_C;
      K0    : Unsigned_64;
      K1    : Unsigned_64) return unsigned_char
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_integrity_status",
      Post          => Policy_Integrity_Status'Result <= 2;

   procedure Policy_Apply_Update
     (State          : in out Policy_State_C;
      K0             : Unsigned_64;
      K1             : Unsigned_64;
      New_Epoch      : Unsigned_64;
      Algo_Raw       : unsigned_char;
      New_Status_Raw : unsigned_char;
      Result         : out unsigned_char)
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_apply_update",
      Post          => Result <= 5;

   procedure Policy_Apply_Snapshot
     (State        : in out Policy_State_C;
      K0           : Unsigned_64;
      K1           : Unsigned_64;
      New_Epoch    : Unsigned_64;
      New_Statuses : Raw_Status_Array;
      Result       : out unsigned_char)
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_apply_snapshot",
      Post          => Result <= 5;

   function Policy_System_Mode
     (State : Policy_State_C;
      K0    : Unsigned_64;
      K1    : Unsigned_64) return unsigned_char
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_system_mode",
      Post          => Policy_System_Mode'Result <= 3;

   function Policy_Is_Suite_Authorized
     (State       : Policy_State_C;
      K0          : Unsigned_64;
      K1          : Unsigned_64;
      Profile_Raw : unsigned_char;
      Suite_Raw   : unsigned_char) return unsigned_char
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_is_suite_authorized",
      Post          => Policy_Is_Suite_Authorized'Result in 0 | 1;

   function Policy_Select_Sig_Suite
     (State       : Policy_State_C;
      K0          : Unsigned_64;
      K1          : Unsigned_64;
      Profile_Raw : unsigned_char) return unsigned_char
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_select_sig_suite",
      Post          => Policy_Select_Sig_Suite'Result <= 7;

   function Policy_Select_KEM_Suite
     (State       : Policy_State_C;
      K0          : Unsigned_64;
      K1          : Unsigned_64;
      Profile_Raw : unsigned_char) return unsigned_char
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_policy_select_kem_suite",
      Post          => Policy_Select_KEM_Suite'Result <= 7;

   function Check_Transition
     (From_Raw : unsigned_char;
      To_Raw   : unsigned_char) return unsigned_char
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_check_transition",
      Post          => Check_Transition'Result in 0 | 1;

   function Check_Orthogonal_Pair
     (Fam_A_Raw  : unsigned_char;
      Stat_A_Raw : unsigned_char;
      Fam_B_Raw  : unsigned_char;
      Stat_B_Raw : unsigned_char) return unsigned_char
   with
      Export        => True,
      Convention    => C,
      External_Name => "aegis_check_orthogonal_pair",
      Post          => Check_Orthogonal_Pair'Result in 0 | 1;

end Aegis_FFI;
