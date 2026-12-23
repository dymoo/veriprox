import Lake
open Lake DSL

package veriprox where
  leanOptions := #[
    ⟨`autoImplicit, false⟩
  ]

@[default_target]
lean_lib Veriprox where
  roots := #[`Veriprox]
