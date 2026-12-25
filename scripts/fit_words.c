// Streaming logistic regression over words, beginnings and pairs, with filled-in values.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
static uint32_t T[256]; static int ready=0;
static void init(){ if(ready) return; for(uint32_t i=0;i<256;i++){uint32_t c=i;for(int k=0;k<8;k++)c=c&1?0xEDB88320u^(c>>1):c>>1;T[i]=c;} ready=1; }
static inline uint32_t up(uint32_t c,const char*s,int n){ while(n--) c=T[(c^(uint8_t)*s++)&255]^(c>>8); return c; }
typedef struct { const char*blob; const int64_t*at; } Vocab;      // word id -> bytes
#define RND(s) (s^=s<<13,s^=s>>7,s^=s<<17,s)
static inline double u01(uint64_t*s){ return (RND(*s)>>11)*(1.0/9007199254740992.0); }
#define MW 40
// renders one message: items >=0 word, -1 value, -2 error text. returns number of words
static int render(const int32_t*it,int n,const int32_t*pool,int64_t npool,const int32_t*err,const int64_t*eat,int64_t nerr,double pv,double pe,uint64_t*s,int32_t*out){
  int m=0;
  for(int i=0;i<n&&m<MW;i++){
    if(it[i]>=0){ out[m++]=it[i]; continue; }
    double r=u01(s);
    if(it[i]==-2 && nerr && r<pe){ int64_t e=RND(*s)%nerr; for(int64_t k=eat[e];k<eat[e+1]&&m<MW;k++) out[m++]=err[k]; }
    else if(npool && r<pv+(it[i]==-2?pe:0)){ out[m++]=pool[RND(*s)%npool]; if(m<MW&&(RND(*s)&1)) out[m++]=pool[RND(*s)%npool]; }
  }
  return m;
}
static int cmp(const void*a,const void*b){ uint32_t x=*(uint32_t*)a,y=*(uint32_t*)b; return x<y?-1:x>y; }
static int slots(const Vocab*v,const int32_t*w,int m,uint32_t mask,int stem,uint32_t*o){
  int k=0;
  for(int i=0;i<m;i++){
    const char*s=v->blob+v->at[w[i]]; int n=v->at[w[i]+1]-v->at[w[i]];
    uint32_t c=up(0xFFFFFFFFu,s,n); o[k++]=(c^0xFFFFFFFFu)&mask;
    if(n>stem){ uint32_t b=up(0xFFFFFFFFu,"^",1); o[k++]=(up(b,s,stem)^0xFFFFFFFFu)&mask; }
    if(i+1<m){ const char*t=v->blob+v->at[w[i+1]]; int q=v->at[w[i+1]+1]-v->at[w[i+1]]; c=up(c," ",1); o[k++]=(up(c,t,q)^0xFFFFFFFFu)&mask; }
  }
  qsort(o,k,4,cmp); int j=0; for(int i=0;i<k;i++) if(!j||o[i]!=o[j-1]) o[j++]=o[i];
  return j;
}
// order: which rows, in the order to be seen. returns how many were seen with label>0.5
int64_t fit(const char*blob,const int64_t*vat,const int32_t*items,const int64_t*at,const float*y,const float*w,
  const int32_t*order,int64_t norder,const int32_t*pool,int64_t npool,const int32_t*err,const int64_t*eat,int64_t nerr,
  double pv,double pe,uint32_t nslots,int stem,double lr,double l2,uint64_t seed,float*th,float*sp,double*bias,double*sb){
  init(); Vocab v={blob,vat}; uint32_t o[3*MW+4]; int32_t ws[MW+4]; int64_t bad=0; uint64_t s=seed*0x9E3779B97F4A7C15ull+1;
  for(int64_t j=0;j<norder;j++){
    int i=order[j]; int m=render(items+at[i],at[i+1]-at[i],pool,npool,err,eat,nerr,pv,pe,&s,ws); if(m<2) continue;
    int k=slots(&v,ws,m,nslots-1,stem,o); double z=0; for(int a=0;a<k;a++) z+=th[o[a]]; double sc=1/sqrt(k); z=z*sc+*bias;
    double p=1/(1+exp(z<-30?30:z>30?-30:-z)), g=w[i]*(p-y[i]); bad+=y[i]>0.5;
    double gs=g*sc; for(int a=0;a<k;a++){ float*t=th+o[a]; double q=gs+l2**t; sp[o[a]]+=q*q; *t-=lr*q/sqrt(sp[o[a]]); }
    *sb+=g*g; *bias-=lr*g/sqrt(*sb);
  }
  return bad;
}
// writes rendered texts as word ids, for the second layer. returns total words
int64_t draw(const int32_t*items,const int64_t*at,const int32_t*order,int64_t n,const int32_t*pool,int64_t npool,const int32_t*err,const int64_t*eat,int64_t nerr,double pv,double pe,uint64_t seed,int32_t*out,int64_t*oat){
  uint64_t s=seed*0x9E3779B97F4A7C15ull+1; int64_t k=0; oat[0]=0;
  for(int64_t j=0;j<n;j++){ int i=order[j]; k+=render(items+at[i],at[i+1]-at[i],pool,npool,err,eat,nerr,pv,pe,&s,out+k); oat[j+1]=k; }
  return k;
}
void score(const char*blob,const int64_t*vat,const int32_t*items,const int64_t*at,int64_t n,uint32_t nslots,int stem,const float*th,double bias,float*out){
  init(); Vocab v={blob,vat}; uint32_t o[3*MW+4]; int32_t ws[MW+4]; uint64_t s=1;
  for(int64_t i=0;i<n;i++){ int m=render(items+at[i],at[i+1]-at[i],0,0,0,0,0,0,0,&s,ws); int k=slots(&v,ws,m,nslots-1,stem,o); double z=0; for(int a=0;a<k;a++) z+=th[o[a]]; out[i]=z/sqrt(k?k:1)+bias; }
}
