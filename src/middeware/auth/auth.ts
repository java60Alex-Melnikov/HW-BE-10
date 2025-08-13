import { Request, Response, NextFunction } from "express";
import JwtUtil from "../../security/JwtUtil.ts";

interface AuthRequest extends Request {
  username?: string;
  role?: string;
}

export class AuthenticationError extends Error {
    constructor(message: string) {
      super(message);
      this.name = "AuthenticationError";
    }
  }
  
  export class AuthorizationError extends Error {
    constructor(message: string) {
      super(message);
      this.name = "AuthorizationError";
    }
  }

export function auth(requiredRoles: string[]) {
  return (req: AuthRequest, res: Response, next: NextFunction): void => {
    const authHeader = req.header("Authorization");
    
    if (!authHeader || !authHeader.startsWith("Bearer")) {
      res.status(401).send("Authentication required");
      return;
    }
    const token = authHeader.substring(7);
    
    try {
      const payload = JwtUtil.verifyToken(token);
      req.username = payload.sub;
      req.role = payload.role;
    } catch {
      res.status(401).send("Invalid token");
      return;
    }
    
    if (!requiredRoles.includes(req.role!)) {
      res.status(403).send("Insufficient permissions");
      return;
    }
    next();
  };
}