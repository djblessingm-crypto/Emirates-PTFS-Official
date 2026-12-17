"use strict";
// Run locally for each staff member. The password is entered in your local terminal and never committed.
const crypto=require("node:crypto"),readline=require("node:readline");
const rl=readline.createInterface({input:process.stdin,output:process.stdout});
rl.question("Enter one private staff password (local terminal input): ",password=>{
 const salt=crypto.randomBytes(16).toString("hex"),hash=crypto.scryptSync(password,salt,64).toString("hex");
 console.log("\nCopy this salt:hash value into the backend host secret only:\n"+salt+":"+hash);
 rl.close();
});
