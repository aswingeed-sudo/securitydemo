package com.example.securitydemo.jwt;

import lombok.Data;

import javax.annotation.sql.DataSourceDefinition;

@Data
public class LoginRequest {

    String username;
    String password;

}
