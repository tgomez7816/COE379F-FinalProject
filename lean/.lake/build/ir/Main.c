// Lean compiler output
// Module: Main
// Imports: Init TrustShield.Monitor
#include <lean/lean.h>
#if defined(__clang__)
#pragma clang diagnostic ignored "-Wunused-parameter"
#pragma clang diagnostic ignored "-Wunused-label"
#elif defined(__GNUC__) && !defined(__CLANG__)
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-label"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#endif
#ifdef __cplusplus
extern "C" {
#endif
static lean_object* l_parseAuth___closed__3;
lean_object* lean_string_utf8_extract(lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* _lean_main(lean_object*);
static lean_object* l_verdictName___closed__2;
LEAN_EXPORT lean_object* l_loop___lambda__1___boxed(lean_object*, lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_verdictName___boxed(lean_object*);
static lean_object* l_parseAuth___closed__4;
static lean_object* l_parseAuth___closed__6;
lean_object* l_String_toNat_x3f(lean_object*);
LEAN_EXPORT lean_object* l_handle___boxed(lean_object*);
uint8_t l_TrustShield_decide(lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_parseBool___boxed(lean_object*);
LEAN_EXPORT lean_object* l_loop___lambda__1(lean_object*, lean_object*, lean_object*, lean_object*, lean_object*);
uint8_t lean_string_dec_eq(lean_object*, lean_object*);
lean_object* lean_string_utf8_byte_size(lean_object*);
lean_object* lean_get_stdout(lean_object*);
static lean_object* l_verdictName___closed__3;
LEAN_EXPORT lean_object* l_List_filterTR_loop___at_handle___spec__1(lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_handle(lean_object*);
uint8_t l_instDecidableNot___rarg(uint8_t);
lean_object* l_String_splitOnAux(lean_object*, lean_object*, lean_object*, lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_parseAuth___boxed(lean_object*);
static lean_object* l_parseBool___closed__4;
lean_object* lean_get_stdin(lean_object*);
static lean_object* l_parseBool___closed__3;
static lean_object* l_parseBool___closed__1;
static lean_object* l_List_filterTR_loop___at_handle___spec__1___closed__1;
static uint8_t l_handle___closed__2;
lean_object* l_Substring_takeWhileAux___at_Substring_trimLeft___spec__1(lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_verdictName(uint8_t);
static lean_object* l_parseAuth___closed__5;
uint8_t lean_nat_dec_eq(lean_object*, lean_object*);
lean_object* l_Substring_takeRightWhileAux___at_Substring_trimRight___spec__1(lean_object*, lean_object*, lean_object*);
static lean_object* l_parseAuth___closed__2;
LEAN_EXPORT lean_object* l_loop(lean_object*, lean_object*, lean_object*);
lean_object* l_List_reverse___rarg(lean_object*);
static lean_object* l_parseAuth___closed__1;
static lean_object* l_parseBool___closed__2;
static lean_object* l_handle___closed__4;
static lean_object* l_handle___closed__1;
lean_object* l_IO_FS_Stream_putStrLn(lean_object*, lean_object*, lean_object*);
LEAN_EXPORT lean_object* l_parseBool(lean_object*);
static lean_object* l_handle___closed__3;
LEAN_EXPORT lean_object* l_parseAuth(lean_object*);
static lean_object* l_verdictName___closed__1;
static lean_object* _init_l_parseAuth___closed__1() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("pass", 4, 4);
return x_1;
}
}
static lean_object* _init_l_parseAuth___closed__2() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("fail", 4, 4);
return x_1;
}
}
static lean_object* _init_l_parseAuth___closed__3() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("none", 4, 4);
return x_1;
}
}
static lean_object* _init_l_parseAuth___closed__4() {
_start:
{
uint8_t x_1; lean_object* x_2; lean_object* x_3; 
x_1 = 2;
x_2 = lean_box(x_1);
x_3 = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(x_3, 0, x_2);
return x_3;
}
}
static lean_object* _init_l_parseAuth___closed__5() {
_start:
{
uint8_t x_1; lean_object* x_2; lean_object* x_3; 
x_1 = 1;
x_2 = lean_box(x_1);
x_3 = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(x_3, 0, x_2);
return x_3;
}
}
static lean_object* _init_l_parseAuth___closed__6() {
_start:
{
uint8_t x_1; lean_object* x_2; lean_object* x_3; 
x_1 = 0;
x_2 = lean_box(x_1);
x_3 = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(x_3, 0, x_2);
return x_3;
}
}
LEAN_EXPORT lean_object* l_parseAuth(lean_object* x_1) {
_start:
{
lean_object* x_2; uint8_t x_3; 
x_2 = l_parseAuth___closed__1;
x_3 = lean_string_dec_eq(x_1, x_2);
if (x_3 == 0)
{
lean_object* x_4; uint8_t x_5; 
x_4 = l_parseAuth___closed__2;
x_5 = lean_string_dec_eq(x_1, x_4);
if (x_5 == 0)
{
lean_object* x_6; uint8_t x_7; 
x_6 = l_parseAuth___closed__3;
x_7 = lean_string_dec_eq(x_1, x_6);
if (x_7 == 0)
{
lean_object* x_8; 
x_8 = lean_box(0);
return x_8;
}
else
{
lean_object* x_9; 
x_9 = l_parseAuth___closed__4;
return x_9;
}
}
else
{
lean_object* x_10; 
x_10 = l_parseAuth___closed__5;
return x_10;
}
}
else
{
lean_object* x_11; 
x_11 = l_parseAuth___closed__6;
return x_11;
}
}
}
LEAN_EXPORT lean_object* l_parseAuth___boxed(lean_object* x_1) {
_start:
{
lean_object* x_2; 
x_2 = l_parseAuth(x_1);
lean_dec(x_1);
return x_2;
}
}
static lean_object* _init_l_parseBool___closed__1() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("true", 4, 4);
return x_1;
}
}
static lean_object* _init_l_parseBool___closed__2() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("false", 5, 5);
return x_1;
}
}
static lean_object* _init_l_parseBool___closed__3() {
_start:
{
uint8_t x_1; lean_object* x_2; lean_object* x_3; 
x_1 = 0;
x_2 = lean_box(x_1);
x_3 = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(x_3, 0, x_2);
return x_3;
}
}
static lean_object* _init_l_parseBool___closed__4() {
_start:
{
uint8_t x_1; lean_object* x_2; lean_object* x_3; 
x_1 = 1;
x_2 = lean_box(x_1);
x_3 = lean_alloc_ctor(1, 1, 0);
lean_ctor_set(x_3, 0, x_2);
return x_3;
}
}
LEAN_EXPORT lean_object* l_parseBool(lean_object* x_1) {
_start:
{
lean_object* x_2; uint8_t x_3; 
x_2 = l_parseBool___closed__1;
x_3 = lean_string_dec_eq(x_1, x_2);
if (x_3 == 0)
{
lean_object* x_4; uint8_t x_5; 
x_4 = l_parseBool___closed__2;
x_5 = lean_string_dec_eq(x_1, x_4);
if (x_5 == 0)
{
lean_object* x_6; 
x_6 = lean_box(0);
return x_6;
}
else
{
lean_object* x_7; 
x_7 = l_parseBool___closed__3;
return x_7;
}
}
else
{
lean_object* x_8; 
x_8 = l_parseBool___closed__4;
return x_8;
}
}
}
LEAN_EXPORT lean_object* l_parseBool___boxed(lean_object* x_1) {
_start:
{
lean_object* x_2; 
x_2 = l_parseBool(x_1);
lean_dec(x_1);
return x_2;
}
}
static lean_object* _init_l_verdictName___closed__1() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("verified", 8, 8);
return x_1;
}
}
static lean_object* _init_l_verdictName___closed__2() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("deliver", 7, 7);
return x_1;
}
}
static lean_object* _init_l_verdictName___closed__3() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("quarantine", 10, 10);
return x_1;
}
}
LEAN_EXPORT lean_object* l_verdictName(uint8_t x_1) {
_start:
{
switch (x_1) {
case 0:
{
lean_object* x_2; 
x_2 = l_verdictName___closed__1;
return x_2;
}
case 1:
{
lean_object* x_3; 
x_3 = l_verdictName___closed__2;
return x_3;
}
default: 
{
lean_object* x_4; 
x_4 = l_verdictName___closed__3;
return x_4;
}
}
}
}
LEAN_EXPORT lean_object* l_verdictName___boxed(lean_object* x_1) {
_start:
{
uint8_t x_2; lean_object* x_3; 
x_2 = lean_unbox(x_1);
lean_dec(x_1);
x_3 = l_verdictName(x_2);
return x_3;
}
}
static lean_object* _init_l_List_filterTR_loop___at_handle___spec__1___closed__1() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("", 0, 0);
return x_1;
}
}
LEAN_EXPORT lean_object* l_List_filterTR_loop___at_handle___spec__1(lean_object* x_1, lean_object* x_2) {
_start:
{
if (lean_obj_tag(x_1) == 0)
{
lean_object* x_3; 
x_3 = l_List_reverse___rarg(x_2);
return x_3;
}
else
{
uint8_t x_4; 
x_4 = !lean_is_exclusive(x_1);
if (x_4 == 0)
{
lean_object* x_5; lean_object* x_6; lean_object* x_7; uint8_t x_8; uint8_t x_9; 
x_5 = lean_ctor_get(x_1, 0);
x_6 = lean_ctor_get(x_1, 1);
x_7 = l_List_filterTR_loop___at_handle___spec__1___closed__1;
x_8 = lean_string_dec_eq(x_5, x_7);
x_9 = l_instDecidableNot___rarg(x_8);
if (x_9 == 0)
{
lean_free_object(x_1);
lean_dec(x_5);
x_1 = x_6;
goto _start;
}
else
{
lean_ctor_set(x_1, 1, x_2);
{
lean_object* _tmp_0 = x_6;
lean_object* _tmp_1 = x_1;
x_1 = _tmp_0;
x_2 = _tmp_1;
}
goto _start;
}
}
else
{
lean_object* x_12; lean_object* x_13; lean_object* x_14; uint8_t x_15; uint8_t x_16; 
x_12 = lean_ctor_get(x_1, 0);
x_13 = lean_ctor_get(x_1, 1);
lean_inc(x_13);
lean_inc(x_12);
lean_dec(x_1);
x_14 = l_List_filterTR_loop___at_handle___spec__1___closed__1;
x_15 = lean_string_dec_eq(x_12, x_14);
x_16 = l_instDecidableNot___rarg(x_15);
if (x_16 == 0)
{
lean_dec(x_12);
x_1 = x_13;
goto _start;
}
else
{
lean_object* x_18; 
x_18 = lean_alloc_ctor(1, 2, 0);
lean_ctor_set(x_18, 0, x_12);
lean_ctor_set(x_18, 1, x_2);
x_1 = x_13;
x_2 = x_18;
goto _start;
}
}
}
}
}
static lean_object* _init_l_handle___closed__1() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked(" ", 1, 1);
return x_1;
}
}
static uint8_t _init_l_handle___closed__2() {
_start:
{
lean_object* x_1; lean_object* x_2; uint8_t x_3; 
x_1 = l_handle___closed__1;
x_2 = l_List_filterTR_loop___at_handle___spec__1___closed__1;
x_3 = lean_string_dec_eq(x_1, x_2);
return x_3;
}
}
static lean_object* _init_l_handle___closed__3() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("error:arity", 11, 11);
return x_1;
}
}
static lean_object* _init_l_handle___closed__4() {
_start:
{
lean_object* x_1; 
x_1 = lean_mk_string_unchecked("error:bad-field", 15, 15);
return x_1;
}
}
LEAN_EXPORT lean_object* l_handle(lean_object* x_1) {
_start:
{
lean_object* x_2; lean_object* x_3; lean_object* x_4; lean_object* x_5; lean_object* x_6; lean_object* x_7; lean_object* x_8; uint8_t x_61; 
x_2 = lean_string_utf8_byte_size(x_1);
x_3 = lean_unsigned_to_nat(0u);
x_4 = l_Substring_takeWhileAux___at_Substring_trimLeft___spec__1(x_1, x_2, x_3);
x_5 = l_Substring_takeRightWhileAux___at_Substring_trimRight___spec__1(x_1, x_4, x_2);
x_6 = lean_string_utf8_extract(x_1, x_4, x_5);
lean_dec(x_5);
lean_dec(x_4);
x_7 = lean_box(0);
x_61 = l_handle___closed__2;
if (x_61 == 0)
{
lean_object* x_62; lean_object* x_63; 
x_62 = l_handle___closed__1;
x_63 = l_String_splitOnAux(x_6, x_62, x_3, x_3, x_3, x_7);
lean_dec(x_6);
x_8 = x_63;
goto block_60;
}
else
{
lean_object* x_64; 
x_64 = lean_alloc_ctor(1, 2, 0);
lean_ctor_set(x_64, 0, x_6);
lean_ctor_set(x_64, 1, x_7);
x_8 = x_64;
goto block_60;
}
block_60:
{
lean_object* x_9; 
x_9 = l_List_filterTR_loop___at_handle___spec__1(x_8, x_7);
if (lean_obj_tag(x_9) == 0)
{
lean_object* x_10; 
x_10 = l_handle___closed__3;
return x_10;
}
else
{
lean_object* x_11; 
x_11 = lean_ctor_get(x_9, 1);
lean_inc(x_11);
if (lean_obj_tag(x_11) == 0)
{
lean_object* x_12; 
lean_dec(x_9);
x_12 = l_handle___closed__3;
return x_12;
}
else
{
lean_object* x_13; 
x_13 = lean_ctor_get(x_11, 1);
lean_inc(x_13);
if (lean_obj_tag(x_13) == 0)
{
lean_object* x_14; 
lean_dec(x_11);
lean_dec(x_9);
x_14 = l_handle___closed__3;
return x_14;
}
else
{
lean_object* x_15; 
x_15 = lean_ctor_get(x_13, 1);
lean_inc(x_15);
if (lean_obj_tag(x_15) == 0)
{
lean_object* x_16; 
lean_dec(x_13);
lean_dec(x_11);
lean_dec(x_9);
x_16 = l_handle___closed__3;
return x_16;
}
else
{
lean_object* x_17; 
x_17 = lean_ctor_get(x_15, 1);
lean_inc(x_17);
if (lean_obj_tag(x_17) == 0)
{
lean_object* x_18; 
lean_dec(x_15);
lean_dec(x_13);
lean_dec(x_11);
lean_dec(x_9);
x_18 = l_handle___closed__3;
return x_18;
}
else
{
lean_object* x_19; 
x_19 = lean_ctor_get(x_17, 1);
lean_inc(x_19);
if (lean_obj_tag(x_19) == 0)
{
lean_object* x_20; 
lean_dec(x_17);
lean_dec(x_15);
lean_dec(x_13);
lean_dec(x_11);
lean_dec(x_9);
x_20 = l_handle___closed__3;
return x_20;
}
else
{
lean_object* x_21; 
x_21 = lean_ctor_get(x_19, 1);
lean_inc(x_21);
if (lean_obj_tag(x_21) == 0)
{
lean_object* x_22; 
lean_dec(x_19);
lean_dec(x_17);
lean_dec(x_15);
lean_dec(x_13);
lean_dec(x_11);
lean_dec(x_9);
x_22 = l_handle___closed__3;
return x_22;
}
else
{
lean_object* x_23; 
x_23 = lean_ctor_get(x_21, 1);
lean_inc(x_23);
if (lean_obj_tag(x_23) == 0)
{
lean_object* x_24; lean_object* x_25; lean_object* x_26; lean_object* x_27; lean_object* x_28; lean_object* x_29; lean_object* x_30; lean_object* x_31; 
x_24 = lean_ctor_get(x_9, 0);
lean_inc(x_24);
lean_dec(x_9);
x_25 = lean_ctor_get(x_11, 0);
lean_inc(x_25);
lean_dec(x_11);
x_26 = lean_ctor_get(x_13, 0);
lean_inc(x_26);
lean_dec(x_13);
x_27 = lean_ctor_get(x_15, 0);
lean_inc(x_27);
lean_dec(x_15);
x_28 = lean_ctor_get(x_17, 0);
lean_inc(x_28);
lean_dec(x_17);
x_29 = lean_ctor_get(x_19, 0);
lean_inc(x_29);
lean_dec(x_19);
x_30 = lean_ctor_get(x_21, 0);
lean_inc(x_30);
lean_dec(x_21);
x_31 = l_parseAuth(x_24);
lean_dec(x_24);
if (lean_obj_tag(x_31) == 0)
{
lean_object* x_32; 
lean_dec(x_30);
lean_dec(x_29);
lean_dec(x_28);
lean_dec(x_27);
lean_dec(x_26);
lean_dec(x_25);
x_32 = l_handle___closed__4;
return x_32;
}
else
{
lean_object* x_33; lean_object* x_34; 
x_33 = lean_ctor_get(x_31, 0);
lean_inc(x_33);
lean_dec(x_31);
x_34 = l_parseAuth(x_25);
lean_dec(x_25);
if (lean_obj_tag(x_34) == 0)
{
lean_object* x_35; 
lean_dec(x_33);
lean_dec(x_30);
lean_dec(x_29);
lean_dec(x_28);
lean_dec(x_27);
lean_dec(x_26);
x_35 = l_handle___closed__4;
return x_35;
}
else
{
lean_object* x_36; lean_object* x_37; 
x_36 = lean_ctor_get(x_34, 0);
lean_inc(x_36);
lean_dec(x_34);
x_37 = l_parseAuth(x_26);
lean_dec(x_26);
if (lean_obj_tag(x_37) == 0)
{
lean_object* x_38; 
lean_dec(x_36);
lean_dec(x_33);
lean_dec(x_30);
lean_dec(x_29);
lean_dec(x_28);
lean_dec(x_27);
x_38 = l_handle___closed__4;
return x_38;
}
else
{
lean_object* x_39; lean_object* x_40; 
x_39 = lean_ctor_get(x_37, 0);
lean_inc(x_39);
lean_dec(x_37);
x_40 = l_parseBool(x_27);
lean_dec(x_27);
if (lean_obj_tag(x_40) == 0)
{
lean_object* x_41; 
lean_dec(x_39);
lean_dec(x_36);
lean_dec(x_33);
lean_dec(x_30);
lean_dec(x_29);
lean_dec(x_28);
x_41 = l_handle___closed__4;
return x_41;
}
else
{
lean_object* x_42; lean_object* x_43; lean_object* x_44; lean_object* x_45; 
x_42 = lean_ctor_get(x_40, 0);
lean_inc(x_42);
lean_dec(x_40);
x_43 = l_String_toNat_x3f(x_28);
lean_dec(x_28);
x_44 = l_String_toNat_x3f(x_29);
lean_dec(x_29);
x_45 = l_String_toNat_x3f(x_30);
lean_dec(x_30);
if (lean_obj_tag(x_43) == 0)
{
lean_object* x_46; 
lean_dec(x_45);
lean_dec(x_44);
lean_dec(x_42);
lean_dec(x_39);
lean_dec(x_36);
lean_dec(x_33);
x_46 = l_handle___closed__4;
return x_46;
}
else
{
if (lean_obj_tag(x_44) == 0)
{
lean_object* x_47; 
lean_dec(x_45);
lean_dec(x_43);
lean_dec(x_42);
lean_dec(x_39);
lean_dec(x_36);
lean_dec(x_33);
x_47 = l_handle___closed__4;
return x_47;
}
else
{
if (lean_obj_tag(x_45) == 0)
{
lean_object* x_48; 
lean_dec(x_44);
lean_dec(x_43);
lean_dec(x_42);
lean_dec(x_39);
lean_dec(x_36);
lean_dec(x_33);
x_48 = l_handle___closed__4;
return x_48;
}
else
{
lean_object* x_49; lean_object* x_50; lean_object* x_51; lean_object* x_52; uint8_t x_53; uint8_t x_54; uint8_t x_55; uint8_t x_56; uint8_t x_57; lean_object* x_58; 
x_49 = lean_ctor_get(x_43, 0);
lean_inc(x_49);
lean_dec(x_43);
x_50 = lean_ctor_get(x_44, 0);
lean_inc(x_50);
lean_dec(x_44);
x_51 = lean_ctor_get(x_45, 0);
lean_inc(x_51);
lean_dec(x_45);
x_52 = lean_alloc_ctor(0, 0, 4);
x_53 = lean_unbox(x_33);
lean_dec(x_33);
lean_ctor_set_uint8(x_52, 0, x_53);
x_54 = lean_unbox(x_36);
lean_dec(x_36);
lean_ctor_set_uint8(x_52, 1, x_54);
x_55 = lean_unbox(x_39);
lean_dec(x_39);
lean_ctor_set_uint8(x_52, 2, x_55);
x_56 = lean_unbox(x_42);
lean_dec(x_42);
lean_ctor_set_uint8(x_52, 3, x_56);
x_57 = l_TrustShield_decide(x_50, x_51, x_52, x_49);
lean_dec(x_49);
lean_dec(x_52);
lean_dec(x_51);
lean_dec(x_50);
x_58 = l_verdictName(x_57);
return x_58;
}
}
}
}
}
}
}
}
else
{
lean_object* x_59; 
lean_dec(x_23);
lean_dec(x_21);
lean_dec(x_19);
lean_dec(x_17);
lean_dec(x_15);
lean_dec(x_13);
lean_dec(x_11);
lean_dec(x_9);
x_59 = l_handle___closed__3;
return x_59;
}
}
}
}
}
}
}
}
}
}
}
LEAN_EXPORT lean_object* l_handle___boxed(lean_object* x_1) {
_start:
{
lean_object* x_2; 
x_2 = l_handle(x_1);
lean_dec(x_1);
return x_2;
}
}
LEAN_EXPORT lean_object* l_loop___lambda__1(lean_object* x_1, lean_object* x_2, lean_object* x_3, lean_object* x_4, lean_object* x_5) {
_start:
{
lean_object* x_6; lean_object* x_7; lean_object* x_8; lean_object* x_9; lean_object* x_10; lean_object* x_11; uint8_t x_12; 
x_6 = lean_string_utf8_byte_size(x_1);
x_7 = lean_unsigned_to_nat(0u);
x_8 = l_Substring_takeWhileAux___at_Substring_trimLeft___spec__1(x_1, x_6, x_7);
x_9 = l_Substring_takeRightWhileAux___at_Substring_trimRight___spec__1(x_1, x_8, x_6);
x_10 = lean_string_utf8_extract(x_1, x_8, x_9);
lean_dec(x_9);
lean_dec(x_8);
x_11 = lean_string_utf8_byte_size(x_10);
lean_dec(x_10);
x_12 = lean_nat_dec_eq(x_11, x_7);
lean_dec(x_11);
if (x_12 == 0)
{
lean_object* x_13; lean_object* x_14; 
x_13 = l_handle(x_1);
lean_inc(x_2);
x_14 = l_IO_FS_Stream_putStrLn(x_2, x_13, x_5);
if (lean_obj_tag(x_14) == 0)
{
lean_object* x_15; lean_object* x_16; lean_object* x_17; 
x_15 = lean_ctor_get(x_14, 1);
lean_inc(x_15);
lean_dec(x_14);
x_16 = lean_ctor_get(x_2, 0);
lean_inc(x_16);
x_17 = lean_apply_1(x_16, x_15);
if (lean_obj_tag(x_17) == 0)
{
lean_object* x_18; lean_object* x_19; 
x_18 = lean_ctor_get(x_17, 1);
lean_inc(x_18);
lean_dec(x_17);
x_19 = l_loop(x_3, x_2, x_18);
return x_19;
}
else
{
uint8_t x_20; 
lean_dec(x_3);
lean_dec(x_2);
x_20 = !lean_is_exclusive(x_17);
if (x_20 == 0)
{
return x_17;
}
else
{
lean_object* x_21; lean_object* x_22; lean_object* x_23; 
x_21 = lean_ctor_get(x_17, 0);
x_22 = lean_ctor_get(x_17, 1);
lean_inc(x_22);
lean_inc(x_21);
lean_dec(x_17);
x_23 = lean_alloc_ctor(1, 2, 0);
lean_ctor_set(x_23, 0, x_21);
lean_ctor_set(x_23, 1, x_22);
return x_23;
}
}
}
else
{
uint8_t x_24; 
lean_dec(x_3);
lean_dec(x_2);
x_24 = !lean_is_exclusive(x_14);
if (x_24 == 0)
{
return x_14;
}
else
{
lean_object* x_25; lean_object* x_26; lean_object* x_27; 
x_25 = lean_ctor_get(x_14, 0);
x_26 = lean_ctor_get(x_14, 1);
lean_inc(x_26);
lean_inc(x_25);
lean_dec(x_14);
x_27 = lean_alloc_ctor(1, 2, 0);
lean_ctor_set(x_27, 0, x_25);
lean_ctor_set(x_27, 1, x_26);
return x_27;
}
}
}
else
{
lean_object* x_28; 
x_28 = l_loop(x_3, x_2, x_5);
return x_28;
}
}
}
LEAN_EXPORT lean_object* l_loop(lean_object* x_1, lean_object* x_2, lean_object* x_3) {
_start:
{
lean_object* x_4; lean_object* x_5; 
x_4 = lean_ctor_get(x_1, 3);
lean_inc(x_4);
x_5 = lean_apply_1(x_4, x_3);
if (lean_obj_tag(x_5) == 0)
{
uint8_t x_6; 
x_6 = !lean_is_exclusive(x_5);
if (x_6 == 0)
{
lean_object* x_7; lean_object* x_8; lean_object* x_9; lean_object* x_10; uint8_t x_11; 
x_7 = lean_ctor_get(x_5, 0);
x_8 = lean_ctor_get(x_5, 1);
x_9 = lean_string_utf8_byte_size(x_7);
x_10 = lean_unsigned_to_nat(0u);
x_11 = lean_nat_dec_eq(x_9, x_10);
lean_dec(x_9);
if (x_11 == 0)
{
lean_object* x_12; lean_object* x_13; 
lean_free_object(x_5);
x_12 = lean_box(0);
x_13 = l_loop___lambda__1(x_7, x_2, x_1, x_12, x_8);
lean_dec(x_7);
return x_13;
}
else
{
lean_object* x_14; 
lean_dec(x_7);
lean_dec(x_2);
lean_dec(x_1);
x_14 = lean_box(0);
lean_ctor_set(x_5, 0, x_14);
return x_5;
}
}
else
{
lean_object* x_15; lean_object* x_16; lean_object* x_17; lean_object* x_18; uint8_t x_19; 
x_15 = lean_ctor_get(x_5, 0);
x_16 = lean_ctor_get(x_5, 1);
lean_inc(x_16);
lean_inc(x_15);
lean_dec(x_5);
x_17 = lean_string_utf8_byte_size(x_15);
x_18 = lean_unsigned_to_nat(0u);
x_19 = lean_nat_dec_eq(x_17, x_18);
lean_dec(x_17);
if (x_19 == 0)
{
lean_object* x_20; lean_object* x_21; 
x_20 = lean_box(0);
x_21 = l_loop___lambda__1(x_15, x_2, x_1, x_20, x_16);
lean_dec(x_15);
return x_21;
}
else
{
lean_object* x_22; lean_object* x_23; 
lean_dec(x_15);
lean_dec(x_2);
lean_dec(x_1);
x_22 = lean_box(0);
x_23 = lean_alloc_ctor(0, 2, 0);
lean_ctor_set(x_23, 0, x_22);
lean_ctor_set(x_23, 1, x_16);
return x_23;
}
}
}
else
{
uint8_t x_24; 
lean_dec(x_2);
lean_dec(x_1);
x_24 = !lean_is_exclusive(x_5);
if (x_24 == 0)
{
return x_5;
}
else
{
lean_object* x_25; lean_object* x_26; lean_object* x_27; 
x_25 = lean_ctor_get(x_5, 0);
x_26 = lean_ctor_get(x_5, 1);
lean_inc(x_26);
lean_inc(x_25);
lean_dec(x_5);
x_27 = lean_alloc_ctor(1, 2, 0);
lean_ctor_set(x_27, 0, x_25);
lean_ctor_set(x_27, 1, x_26);
return x_27;
}
}
}
}
LEAN_EXPORT lean_object* l_loop___lambda__1___boxed(lean_object* x_1, lean_object* x_2, lean_object* x_3, lean_object* x_4, lean_object* x_5) {
_start:
{
lean_object* x_6; 
x_6 = l_loop___lambda__1(x_1, x_2, x_3, x_4, x_5);
lean_dec(x_4);
lean_dec(x_1);
return x_6;
}
}
LEAN_EXPORT lean_object* _lean_main(lean_object* x_1) {
_start:
{
lean_object* x_2; lean_object* x_3; lean_object* x_4; lean_object* x_5; lean_object* x_6; lean_object* x_7; lean_object* x_8; 
x_2 = lean_get_stdin(x_1);
x_3 = lean_ctor_get(x_2, 0);
lean_inc(x_3);
x_4 = lean_ctor_get(x_2, 1);
lean_inc(x_4);
lean_dec(x_2);
x_5 = lean_get_stdout(x_4);
x_6 = lean_ctor_get(x_5, 0);
lean_inc(x_6);
x_7 = lean_ctor_get(x_5, 1);
lean_inc(x_7);
lean_dec(x_5);
x_8 = l_loop(x_3, x_6, x_7);
return x_8;
}
}
lean_object* initialize_Init(uint8_t builtin, lean_object*);
lean_object* initialize_TrustShield_Monitor(uint8_t builtin, lean_object*);
static bool _G_initialized = false;
LEAN_EXPORT lean_object* initialize_Main(uint8_t builtin, lean_object* w) {
lean_object * res;
if (_G_initialized) return lean_io_result_mk_ok(lean_box(0));
_G_initialized = true;
res = initialize_Init(builtin, lean_io_mk_world());
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
res = initialize_TrustShield_Monitor(builtin, lean_io_mk_world());
if (lean_io_result_is_error(res)) return res;
lean_dec_ref(res);
l_parseAuth___closed__1 = _init_l_parseAuth___closed__1();
lean_mark_persistent(l_parseAuth___closed__1);
l_parseAuth___closed__2 = _init_l_parseAuth___closed__2();
lean_mark_persistent(l_parseAuth___closed__2);
l_parseAuth___closed__3 = _init_l_parseAuth___closed__3();
lean_mark_persistent(l_parseAuth___closed__3);
l_parseAuth___closed__4 = _init_l_parseAuth___closed__4();
lean_mark_persistent(l_parseAuth___closed__4);
l_parseAuth___closed__5 = _init_l_parseAuth___closed__5();
lean_mark_persistent(l_parseAuth___closed__5);
l_parseAuth___closed__6 = _init_l_parseAuth___closed__6();
lean_mark_persistent(l_parseAuth___closed__6);
l_parseBool___closed__1 = _init_l_parseBool___closed__1();
lean_mark_persistent(l_parseBool___closed__1);
l_parseBool___closed__2 = _init_l_parseBool___closed__2();
lean_mark_persistent(l_parseBool___closed__2);
l_parseBool___closed__3 = _init_l_parseBool___closed__3();
lean_mark_persistent(l_parseBool___closed__3);
l_parseBool___closed__4 = _init_l_parseBool___closed__4();
lean_mark_persistent(l_parseBool___closed__4);
l_verdictName___closed__1 = _init_l_verdictName___closed__1();
lean_mark_persistent(l_verdictName___closed__1);
l_verdictName___closed__2 = _init_l_verdictName___closed__2();
lean_mark_persistent(l_verdictName___closed__2);
l_verdictName___closed__3 = _init_l_verdictName___closed__3();
lean_mark_persistent(l_verdictName___closed__3);
l_List_filterTR_loop___at_handle___spec__1___closed__1 = _init_l_List_filterTR_loop___at_handle___spec__1___closed__1();
lean_mark_persistent(l_List_filterTR_loop___at_handle___spec__1___closed__1);
l_handle___closed__1 = _init_l_handle___closed__1();
lean_mark_persistent(l_handle___closed__1);
l_handle___closed__2 = _init_l_handle___closed__2();
l_handle___closed__3 = _init_l_handle___closed__3();
lean_mark_persistent(l_handle___closed__3);
l_handle___closed__4 = _init_l_handle___closed__4();
lean_mark_persistent(l_handle___closed__4);
return lean_io_result_mk_ok(lean_box(0));
}
void lean_initialize_runtime_module();

  #if defined(WIN32) || defined(_WIN32)
  #include <windows.h>
  #endif

  int main(int argc, char ** argv) {
  #if defined(WIN32) || defined(_WIN32)
  SetErrorMode(SEM_FAILCRITICALERRORS);
  #endif
  lean_object* in; lean_object* res;
lean_initialize_runtime_module();
lean_set_panic_messages(false);
res = initialize_Main(1 /* builtin */, lean_io_mk_world());
lean_set_panic_messages(true);
lean_io_mark_end_initialization();
if (lean_io_result_is_ok(res)) {
lean_dec_ref(res);
lean_init_task_manager();
res = _lean_main(lean_io_mk_world());
}
lean_finalize_task_manager();
if (lean_io_result_is_ok(res)) {
  int ret = 0;
  lean_dec_ref(res);
  return ret;
} else {
  lean_io_result_show_error(res);
  lean_dec_ref(res);
  return 1;
}
}
#ifdef __cplusplus
}
#endif
