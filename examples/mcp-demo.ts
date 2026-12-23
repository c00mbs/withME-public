// Demo flow (synthetic): unlock -> remember -> share(consent) -> inspect -> revoke -> verify.
import { MemoryPackage } from "../src/api";
import { createMcpServer } from "../src/mcp-server";
async function main(){const pkg=new MemoryPackage({path:"./mcp-demo.vault.db"});const s=createMcpServer(pkg);
 const call=async(name:string,args:unknown)=>{const r:any=await s.handle({jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:args as any}});console.log(name,r.result.content[0].text);return JSON.parse(r.result.content[0].text);};
 pkg.createIdentity({displayName:"Alice",handle:"alice",passphrase:"demo-passphrase-1"});
 pkg.createIdentity({displayName:"Bob",handle:"bob",passphrase:"demo-passphrase-2"});
 const a=await call("unlock",{handle:"alice",passphrase:"demo-passphrase-1"});
 const b=await call("unlock",{handle:"bob",passphrase:"demo-passphrase-2"});
 await call("remember",{token:a.token,type:"fact",key:"education.school",value:"Cascade",source:"user-stated"});
 const share=await call("share_memory",{ownerToken:a.token,granteeToken:b.token,type:"fact",key:"education.school",granteeHandle:"bob",consent:true});
 await call("list_shares",{token:a.token});
 await call("revoke_share",{token:a.token,shareId:share.id});
 await call("verify_revocation",{ownerToken:a.token,granteeToken:b.token,shareId:share.id});
 pkg.close();}
void main();
