import Account from "../model/Account.ts";
import LoginData from "../model/LoginData.ts";
import JwtUtil from "../security/JwtUtil.ts";
import AccountingService from "./AccountingService.ts";
import { compareSync } from "bcrypt-ts";
 class AccountingServiceMap implements AccountingService {
    private _accounts: Map<string,Account> = new Map();
    constructor() {
      this._accounts.set("user@tel-ran.com", {
        username: "user@tel-ran.com",
        role: "USER",
        password: "$2b$10$S5QDUqba1150KR8S55TuDurwbSWSR/z4RVW0xSR06xVbHJsoFuzV."
      });
      this._accounts.set("admin@tel-ran.com", {
        username: "admin@tel-ran.com",
        role: "ADMIN",
        password: "$2b$10$h2MEyAukUMqd6XlC45INQetngEsVbaB/L9y0kmpY9QA3CHUcKmqiu"
      });
    }
    login(loginData: LoginData): string {
        const account: Account = this._accounts.get(loginData.email);
        if (!account || !compareSync(loginData.password, account.password)) {
            throw new Error("Wrong credentials")
        }
        return JwtUtil.getJWT(account);
    }
    
}
const accountingService = new AccountingServiceMap();
export default accountingService;