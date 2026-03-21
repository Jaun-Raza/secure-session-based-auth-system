# Secure Authentication & Session Security System

This project is a backend authentication system focused on security, session management, and attack detection. The goal of this project was not just to build a simple login system, but to understand how real backend systems handle authentication and protect against malicious activity.

The backend is built using Node.js and Express and follows an access token and refresh token architecture. Access tokens are short lived and are used to access protected routes. When an access token expires, the client can request a new one using a refresh token.

Refresh tokens are stored in the database as part of a session document. This allows the server to track sessions, revoke them if needed, and detect suspicious behavior.

Whenever a refresh token is used, the system performs refresh token rotation. This means the server generates a new refresh token and replaces the previous one. If someone tries to reuse an old refresh token, the system treats it as a suspicious activity and logs the event.

The backend also stores information like IP address, user agent, request route, and timestamps. This helps detect abnormal behavior such as refresh requests coming from unexpected environments.

Redis is used to implement rate limiting to protect authentication routes from brute force attacks. If too many failed login attempts are detected, requests can be temporarily blocked.

BullMQ is used for background processing. Tasks such as security logging and email alerts run asynchronously so they do not slow down the API.

The project runs inside Docker containers which makes the environment consistent and easy to deploy.

## Features

Secure login system  
Access token and refresh token authentication  
Refresh token rotation  
Session tracking and monitoring  
Suspicious activity detection  
IP based rate limiting with Redis  
Security logging system  
Background jobs with BullMQ  
Dockerized Redis environment

## Tech Stack

Node.js  
Express.js  
MongoDB  
Redis  
BullMQ  
Docker  
JWT Authentication

## Example Logged Security Events

LOGIN_SUCCESS  
DATA_GIVEN  
REFRESH_REUSED  
TRYING_TO_BREAK_INTO_THE_SERVER  

These logs include information like IP address, user agent, route, request method, and timestamps.

## Demo

A short demo video explaining the system and showing the attack simulations can be found here:

Instagram Post:  
[POST](https://www.instagram.com/p/DVsG4z9ivuq/?utm_source=ig_web_button_share_sheet&igsh=MzRlODBiNWFlZA==)

## Purpose of the Project

The purpose of this project was to understand deeper backend engineering concepts such as authentication security, session management, token rotation, rate limiting, and system monitoring. It demonstrates how a backend system can detect and respond to suspicious activity instead of only handling basic CRUD authentication.

## Author

Syed Muhammad Jaun Raza Rizvi
Backend Guy
