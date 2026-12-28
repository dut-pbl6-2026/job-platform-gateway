using Microsoft.Extensions.DependencyInjection;
using Yarp.ReverseProxy.Configuration;

namespace Gateway.Api.Tests;

/// <summary>
/// Contract: the public route table is part of the gateway's external behaviour. Each line is
/// RouteId|ClusterId|Path|Methods|AuthorizationPolicy|Order. Changing a route is a deliberate edit here.
/// </summary>
public class RouteContractTests : IClassFixture<GatewayTestFactory>
{
    private static readonly string[] ExpectedRoutes =
    [
            "admin-jobs|job|/api/admin/jobs/{**catch-all}||Admin|",
            "admin-stats|auth|/api/admin/stats||Admin|",
            "admin-users|auth|/api/admin/users/{**catch-all}||Admin|",
            "ai|ai|/api/ai/{**catch-all}||Authenticated|",
            "ai-score-resume|ai|/api/ai/score-resume/{**catch-all}||RecruiterOrAdmin|-1",
            "app-status-flow|app|/api/applications/status-flow|||",
            "apps|app|/api/applications/{**catch-all}||Authenticated|",
            "apps-apply|app|/api/applications|POST|User|",
            "apps-me|app|/api/applications/me|GET|User|",
            "auth|auth|/api/auth/{**catch-all}|||",
            "categories|job|/api/categories/{**catch-all}|GET|HEAD||",
            "checklist|app|/api/checklist/{**catch-all}||Authenticated|",
            "checklist-templates|app|/api/checklist-templates/{**catch-all}||Authenticated|",
            "companies|job|/api/companies/{**catch-all}|GET|HEAD||",
            "companies-create|job|/api/companies|POST|Recruiter|",
            "companies-invite-codes|job|/api/companies/{id:guid}/invite-codes|POST|Recruiter|",
            "companies-join-requests|job|/api/companies/{id:guid}/join-requests||Recruiter|",
            "companies-join-requests-decide|job|/api/companies/{id:guid}/join-requests/{**catch-all}||Recruiter|",
            "companies-logo|job|/api/companies/{id:guid}/logo|POST|DELETE|Recruiter|",
            "companies-me-join-request|job|/api/companies/me/join-request||Authenticated|",
            "companies-me-join-request-escalate|job|/api/companies/me/join-request/escalate||Authenticated|",
            "companies-mine|job|/api/companies/mine|GET|Recruiter|",
            "companies-update|job|/api/companies/{id:guid}|PUT|Recruiter|",
            "cv|profile|/api/cv/{**catch-all}||Authenticated|",
            "docs|app|/api/docs/{**catch-all}||Recruiter|",
            "email-inbound|notif|/api/internal/email/inbound|POST||",
            "email-templates|app|/api/email-templates/{**catch-all}||Authenticated|",
            "health-auth|auth|/health/auth|||",
            "hiring-teams|app|/api/hiring-teams/{**catch-all}||Authenticated|",
            "interviews|app|/api/interviews/{**catch-all}||Authenticated|",
            "jobs|job|/api/jobs/{**catch-all}|GET|HEAD||",
            "jobs-activity|app|/api/jobs/{jobId:guid}/activity||Authenticated|",
            "jobs-candidate-invites|app|/api/jobs/{jobId:guid}/candidate-invites|POST|Recruiter|",
            "jobs-checklist-templates|app|/api/jobs/{jobId:guid}/checklist-templates||Authenticated|",
            "jobs-close|job|/api/jobs/{id:guid}/close|POST|Recruiter|",
            "jobs-create|job|/api/jobs|POST|Recruiter|",
            "jobs-hiring-teams|app|/api/jobs/{jobId:guid}/hiring-teams||Authenticated|",
            "jobs-pipeline-stages|app|/api/jobs/{jobId:guid}/pipeline-stages||Authenticated|",
            "jobs-recommended|job|/api/jobs/recommended|GET|User|",
            "jobs-recruiter|job|/api/jobs/recruiter|GET|Recruiter|",
            "jobs-reopen|job|/api/jobs/{id:guid}/reopen|POST|Recruiter|",
            "jobs-write|job|/api/jobs/{id:guid}|PUT|DELETE|Recruiter|",
            "mcp|mcp|/mcp|||",
            "notifications|notif|/api/notifications/{**catch-all}||Authenticated|",
            "notifications-telegram-webhook|notif|/api/notifications/telegram/webhook|||-1",
            "oauth|auth|/oauth/{**catch-all}|||",
            "oauth-authorization-server|auth|/.well-known/oauth-authorization-server|GET|HEAD||",
            "oauth-protected-resource|mcp|/.well-known/oauth-protected-resource|GET|HEAD||",
            "oauth-protected-resource-mcp|mcp|/.well-known/oauth-protected-resource/mcp|GET|HEAD||",
            "pipeline-stages|app|/api/pipeline-stages/{**catch-all}||Authenticated|",
            "profile-avatars|profile|/api/profiles/avatars/{**catch-all}|GET|HEAD||-1",
            "profile-me|profile|/api/profiles/me|GET|PUT|Authenticated|-1",
            "profiles|profile|/api/profiles/{**catch-all}||Authenticated|",
            "public-profile|profile|/api/profiles/{userId}|GET||",
            "saved-jobs|job|/api/saved-jobs/{**catch-all}||Authenticated|",
            "search|search|/api/search/{**catch-all}|GET|HEAD||",
            "search-semantic|search|/api/search/jobs/semantic|GET|HEAD|Admin|-1",
            "tasks|app|/api/tasks/{**catch-all}||Authenticated|",
    ];

    private readonly GatewayTestFactory _factory;

    public RouteContractTests(GatewayTestFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public void RouteTable_MatchesContract()
    {
        var config = _factory.Services.GetRequiredService<IProxyConfigProvider>().GetConfig();

        var actual = config.Routes
            .OrderBy(r => r.RouteId, StringComparer.Ordinal)
            .Select(r => string.Join('|',
                r.RouteId,
                r.ClusterId,
                r.Match.Path,
                r.Match.Methods is null ? string.Empty : string.Join('|', r.Match.Methods),
                r.AuthorizationPolicy ?? string.Empty,
                r.Order?.ToString() ?? string.Empty))
            .ToArray();

        Assert.Equal(ExpectedRoutes, actual);
    }
}
