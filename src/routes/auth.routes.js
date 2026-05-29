import { Router } from "express";
import * as authController from "../controllers/auth.controller.js";

const authRouter = Router();



authRouter.post("/register", authController.register);

authRouter.post("/login", authController.login);
// /api/auth/get-me
authRouter.get("/get-me", authController.getMe);


authRouter.get("/refresh-token", authController.refreshToken);


authRouter.get("/logout", authController.logout);

export default authRouter;
