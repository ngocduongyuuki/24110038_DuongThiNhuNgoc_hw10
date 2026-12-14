-- Create database for JWT_springboot3 (SQL Server 2022)
IF DB_ID(N'jwt_springboot3') IS NULL
BEGIN
    CREATE DATABASE [jwt_springboot3];
END
GO
