import userModel from '../models/user.model.js';
import crypto from 'crypto';
import config from '../config/config.js';
import jwt from "jsonwebtoken";
import sessionModel from '../models/session.model.js';



export async function register(req, res) {

    const{username , email , password} = req.body;

    const isAlreadyExist = await userModel.findOne({
        $or : [
            {username : username},
            {email : email}
        ]
    })

    if(isAlreadyExist) {
        return res.status(409).json({
            success : false,
            message : "Username or email already exists"
        })
    }

    const hashedPassword = crypto.createHash("sha256").update(password).digest("hex");

    const user = await userModel.create({
        username : username,
        email : email,
        password : hashedPassword
    })


    const refreshToken = jwt.sign({
        id : user._id
    } , 
    config.JWT_SECRET,
    {
        expiresIn :'7d'
    }
    )

    const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");
    const session = await sessionModel.create({
        user : user._id,
        refreshTokenHashing : refreshTokenHash,
        ip : req.ip,
        userAgent : req.headers["user-agent"]

    })


    //Max 15 min token validity Access token
    const accesstoken = jwt.sign({
        id : user._id,
        sessionId : session._id
        } , 
        config.JWT_SECRET,
        {
        expiresIn :'15m'
        }      
    )
    //Refresh token with 7 days validity 


    res.cookie("refreshToken", refreshToken, {
        httpOnly : true,
        secure : process.env.NODE_ENV === "production",
        sameSite : "strict",
        maxAge : 7 * 24 * 60 * 60 * 1000 //7 days
    }) 

    res.status(201).json({
        message: "User Registered Successfully",
        user:{
            username: user.username,
            email: user.email,
            
        },
        accesstoken
    })
}

export async function login(req, res) {
    try {
        const {email, password} = req.body;

        if (!email || !password) {
            return res.status(400).json({
                success: false,
                message: "Email and password are required"
            })
        }

        const user = await userModel.findOne({email: email})
        if(!user){
            return res.status(401).json({
                success: false,
                message: "Invalid credentials"
            })
        }

        const hashedPassword = crypto.createHash("sha256").update(password).digest("hex");
        const isPasswordValid = user.password === hashedPassword;   

        if(!isPasswordValid){
            return res.status(401).json({
                success: false,
                message: "Invalid credentials"
            })
        }

        const refreshToken = jwt.sign({
            id: user._id
        }, 
        config.JWT_SECRET,
        {
            expiresIn: '7d'
        })

        const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");
        const session = await sessionModel.create({
            user: user._id,
            refreshTokenHashing: refreshTokenHash,
            ip: req.ip,
            userAgent: req.headers["user-agent"]
        })

        const accessToken = jwt.sign({
            id: user._id,
            sessionId: session._id
        }, 
        config.JWT_SECRET,
        {
            expiresIn: '15m'
        })

        res.cookie("refreshToken", refreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "strict",
            maxAge: 7 * 24 * 60 * 60 * 1000
        })

        res.status(200).json({
            success: true,
            message: "Logged in successfully",
            user: {
                username: user.username,
                email: user.email
            },
            accessToken
        })
    } catch (error) {
        res.status(500).json({
            success: false,
            message: "Server error"
        })
    }
}



export async function getMe(req, res) {
    const token = req.headers.authorization?.split(" ")[1];

    if(!token) {
        return res.status(401).json({
            success : false,
            message : "Unauthorized"
        })
    }

    const decoded = jwt.verify(token, config.JWT_SECRET);
    const user = await userModel.findById(decoded.id);    
    res.status(200).json({
        message:  "User fetched successfully",
        user: {
            username: user.username,
            email: user.email
        }
    })
}


export async function refreshToken(req, res){
    const refreshToken  = req.cookies.refreshToken;

    if(!refreshToken){
        return res.status(401).json({
            success : false,
            message : "Unauthorized"
        })
    }

    const decoded = jwt.verify(refreshToken, config.JWT_SECRET);


    const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");

    const session = await sessionModel.findOne({
        refreshTokenHashing : refreshTokenHash,
        revoked : false
     })
    if(!session){
        return res.status(401).json({
            success : false,
            message : "Unauthorized"
            })
    }

    const accessToken = jwt.sign({
        id : decoded.id
    } , 
    config.JWT_SECRET,
    {
        expiresIn :'15m'
    })


    const newRefreshToken = jwt.sign({
        id:decoded.id
    } , 
    config.JWT_SECRET,
    {
        expiresIn :'7d'
    })
    res.status(200).json({
        success : true,
        message : "Token refreshed successfully",
        accesstoken : accessToken,
        refreshToken : newRefreshToken
    })
    const newRefreshTokenHash = crypto.createHash("sha256").update(newRefreshToken).digest("hex");
    session.refreshTokenHashing = newRefreshTokenHash;
    await session.save();
    
}


export async function logout(req, res){
    try {
        const refreshToken = req.cookies.refreshToken;
        
        if(!refreshToken){
            return res.status(401).json({
                success: false,
                message: "Unauthorized"
            })
        }
        
        const refreshTokenHash = crypto.createHash("sha256").update(refreshToken).digest("hex");
        
        const session = await sessionModel.findOne({
            refreshTokenHashing: refreshTokenHash,
            revoked: false
        })
        
        if(!session){
            return res.status(401).json({
                success: false,
                message: "Unauthorized"
            })
        }

        jwt.verify(refreshToken, config.JWT_SECRET);
        res.clearCookie("refreshToken");
        
        await sessionModel.findByIdAndDelete(session._id);
        
        res.status(200).json({
            success: true,
            message: "Logged out successfully"
        })
    } catch (error) {
        res.status(401).json({
            success: false,
            message: "Unauthorized"
        })
    }
}





