#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <cmath>
extern "C" {
float fast_inv_sqrt(float); void sha256(const uint8_t*, size_t, uint8_t*);
void otp_xor(const uint8_t*, const uint8_t*, size_t, uint8_t*);
int split_secret(const uint8_t*, size_t, int, int, const uint8_t*, uint8_t*);
int recover_secret(const uint8_t*, int, size_t, uint8_t*);
int execute_dead_mans_float(uint32_t, uint32_t, uint32_t, uint32_t);
int threat_model_report(char*, size_t); uint8_t* rp_alloc(size_t); void rp_reset(); }
static std::string hex(const uint8_t* p, size_t n){ std::string s; char b[3]; for(size_t i=0;i<n;i++){snprintf(b,3,"%02x",p[i]); s+=b;} return s; }
static std::string H(const std::string& m){ uint8_t o[32]; sha256((const uint8_t*)m.data(), m.size(), o); return hex(o,32); }
int main(){
  // NIST vectors + padding boundaries (55/56/63/64/119/120 bytes)
  assert(H("")=="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert(H("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert(H("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")=="248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  assert(H(std::string(1000000,'a'))=="cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  { // cross-check boundaries against sha256sum
    for (int n : {55,56,57,63,64,65,119,120,128}) {
      std::string m(n,'x'); FILE* f=popen(("printf 'x%.0s' $(seq 1 "+std::to_string(n)+") | sha256sum").c_str(),"r");
      char buf[100]={0}; fgets(buf,100,f); pclose(f); assert(H(m)==std::string(buf,64)); } }
  // inverse sqrt within 1%
  assert(std::fabs(fast_inv_sqrt(4.f)-0.5f) < 0.005f);
  // OTP round trip
  uint8_t d[5]={1,2,3,4,5},k[5]={9,8,7,6,5},c[5],p[5]; otp_xor(d,k,5,c); otp_xor(c,k,5,p); assert(!memcmp(d,p,5));
  // Shamir: every 3-subset of 5 recovers; random coefficients
  const size_t L=32; uint8_t sec[L], co[L*2], sh[5*(1+L)]; srand(7);
  for(size_t i=0;i<L;i++) sec[i]=rand(); for(size_t i=0;i<L*2;i++) co[i]=rand();
  assert(split_secret(sec,L,3,5,co,sh)==0);
  int combos=0;
  for(int a=0;a<5;a++)for(int b=a+1;b<5;b++)for(int c2=b+1;c2<5;c2++){
    uint8_t pick[3*(1+L)], out[L]; int idx[3]={a,b,c2};
    for(int i=0;i<3;i++) memcpy(pick+i*(1+L), sh+idx[i]*(1+L), 1+L);
    assert(recover_secret(pick,3,L,out)==0 && !memcmp(out,sec,L)); combos++; }
  assert(combos==10);
  { // 2 shares must not recover
    uint8_t pick[2*(1+L)], out[L]; memcpy(pick,sh,1+L); memcpy(pick+1+L,sh+(1+L),1+L);
    assert(recover_secret(pick,2,L,out)==0 && memcmp(out,sec,L)); }
  { // duplicate x rejected
    uint8_t pick[3*(1+L)], out[L]; for(int i=0;i<3;i++) memcpy(pick+i*(1+L),sh,1+L);
    assert(recover_secret(pick,3,L,out)==-1); }
  // Float state boundaries: 24h grace + 12h simulated delay; no VDF/release.
  assert(execute_dead_mans_float(0,0,86400,43200)==0);
  assert(execute_dead_mans_float(86400,0,86400,43200)==0);
  assert(execute_dead_mans_float(86401,0,86400,43200)==1);
  assert(execute_dead_mans_float(129600,0,86400,43200)==1);
  assert(execute_dead_mans_float(129601,0,86400,43200)==2);
  assert(execute_dead_mans_float(0,1,86400,43200)==0);
  assert(split_secret(nullptr,L,3,5,co,sh)==-1);
  assert(split_secret(sec,L,3,5,nullptr,sh)==-1);
  assert(recover_secret(nullptr,3,L,sec)==-1);
  assert(recover_secret(sh,3,4001,sec)==-1);
  // Arena reset wipes bytes before making the storage reusable.\n  uint8_t* arena_probe = rp_alloc(16); assert(arena_probe != nullptr);\n  memset(arena_probe, 0xA5, 16); rp_reset();\n  for (int i=0;i<16;i++) assert(arena_probe[i] == 0);\n  char rep[2048]; assert(threat_model_report(rep,sizeof rep)>100);
  puts("all C++ tests passed"); puts(rep); }
