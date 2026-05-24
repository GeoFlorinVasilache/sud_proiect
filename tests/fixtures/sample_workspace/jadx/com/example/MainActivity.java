package com.example;

public class MainActivity {
    private static final String API_KEY = "AKIA1234567890ABCDEF";
    private static final String BASE_URL = "http://insecure.example.test/api";

    public void runCommand() throws Exception {
        Runtime.getRuntime().exec("id");
    }
}

