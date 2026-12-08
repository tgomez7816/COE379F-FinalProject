import Lake
open Lake DSL

package trustshield

lean_lib TrustShield

@[default_target]
lean_exe trustshield_monitor where
  root := `Main