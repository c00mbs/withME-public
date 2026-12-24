// Demo flow (synthetic): unlock -> remember -> share(consent) -> inspect -> revoke -> verify.
// Session-bound unlock: passphrase is supplied server-side via
// requestPassphrase (in production: MCP URL elicitation broker page or
// `withme mcp-unlock` terminal broker) — never as a tool argument, and
// no bearer token is ever returned. See docs/MCP.md.
import { MemoryPackage } from "../src/api";
import { createMcpServer } from "../src/mcp-server";
async function main(){const pkg=new MemoryPackage({path:"./mcp-demo.vault.db"});
 const demoPassphrases:Record<string,string>={alice:"demo-passphrase-1",bob:"demo-passphrase-2"};
 const s=createMcpServer(pkg,{requestPassphrase:async(handle)=>demoPassphrases[handle]??null});
 const call=async(name:string,args:unknown)=>{const r:any=await s.handle({jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:args as any}});console.log(name,r.result.content[0].text);return JSON.parse(r.result.content[0].text);};
 pkg.createIdentity({displayName:"Alice",handle:"alice",passphrase:"demo-passphrase-1"});
 pkg.createIdentity({displayName:"Bob",handle:"bob",passphrase:"demo-passphrase-2"});
 await call("unlock",{handle:"alice"});
 await call("unlock",{handle:"bob"});
 await call("remember",{handle:"alice",type:"fact",key:"education.school",value:"Cascade",source:"user-stated"});
 const share=await call("share_memory",{ownerHandle:"alice",type:"fact",key:"education.school",granteeHandle:"bob",consent:true});
 await call("list_shares",{handle:"alice"});
 await call("revoke_share",{handle:"alice",shareId:share.id});
 await call("verify_revocation",{ownerHandle:"alice",granteeHandle:"bob",shareId:share.id});
 s.close();pkg.close();}
void main();
