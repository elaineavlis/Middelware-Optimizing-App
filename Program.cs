var builder = WebApplication.CreateBuilder(args);

// Configure to listen on HTTP only for simplicity
//This setup allows the app to respond only to HTTP requests on http://localhost:5294.
builder.WebHost.ConfigureKestrel(options =>
{
    options.ListenLocalhost(5294);
});

var app = builder.Build();

//Security Event Logging: Log security events for any blocked or failed requests.
// Middleware to log security events if response status indicates an issue
app.Use(async (context, next) =>
{
    await next(); // Run the next middleware first

    if (context.Response.StatusCode >= 400)
    {
        Console.WriteLine($"Security Event: {context.Request.Path} - Status Code: {context.Response.StatusCode}");
    }
});

//Simulated HTTPS Enforcement: 
app.Use(async (context, next) =>
{
    if (context.Request.Query["secure"] != "true")
    {
        context.Response.StatusCode = 400;
        await context.Response.WriteAsync("Simulate HTTPS Enforcement");
    }
    await next();
});

//Short-Circuit Unauthorized Access: Stop further processing for unauthorized requests.
app.Use(async (context, next) =>
{
    if (context.Request.Path == "/unauthorized")
    {
        if (!context.Response.HasStarted)
        {
            context.Response.StatusCode = 401;
            await context.Response.WriteAsync("Short-Circuit Unauthorized Access");
        }
        return;// Exit middleware pipeline early if unauthorized
    }
    await next();
});



//Input Validation: Validate incoming request data and sanitize any unsafe input.
app.Use(async (context, next) =>
{
    var input = context.Request.Query["input"];
    if (!IsValidInput(input))
    {
        if (!context.Response.HasStarted)
        {
            context.Response.StatusCode = 400;
            await context.Response.WriteAsync("Invalid input");
        }    
        return;
    }
    await next();
});

static bool IsValidInput(string input)
{
    return string.IsNullOrEmpty(input) || (input.All(char.IsLetterOrDigit) && !input.Contains("<script>"));
}

//Authentication Checks: Add early authentication checks to restrict access for unauthenticated users.
app.Use(async (context, next) =>
{
    var isAuthenticated = context.Request.Query["authenticated"] == true;
    if (!isAuthenticated)
    {
        context.Response.StatusCode = 403;
        await context.Response.WriteAsync("It is not authenticated");
        return;
    }

    context.Response.Cookies.Append("SecureCookie", "SecureData", new CookieOptions
    {
        HttpOnly = true,
        Secure = true
    });
    await next();
});

//Asynchronous Processing: Implement asynchronous methods to handle I/O operations without blocking other requests.
app.Use(async (context, next) =>
{
    await Task.Delay(100); // Simulate async operation
    if (!context.Response.HasStarted)
    {
        await context.Response.WriteAsync("Processed Asynchronously\n");
    }
    await next();
});

// Final Response Middleware
//This middleware provides a final response message for any request that successfully reaches the end of the pipeline.
app.Run(async (context) =>
{
    if (!context.Response.HasStarted)
    {
        await context.Response.WriteAsync("Final Response from Application\n");
    }
});



app.Run();