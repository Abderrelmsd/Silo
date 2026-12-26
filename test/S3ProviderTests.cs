using System.Net;
using System.Text;
using Amazon.Runtime;
using Amazon.S3;
using Silo.Providers;

namespace Silo.Tests;

public class S3ProviderTests
{
    /// <summary>Answers every request with one status and keeps the upload's signature header, condition and body.</summary>
    private sealed class S3Stub(HttpStatusCode status) : HttpMessageHandler
    {
        public string? ContentSha256 { get; private set; }
        public string? IfNoneMatch { get; private set; }
        public string? Authorization { get; private set; }
        public string Body { get; private set; } = "";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            ContentSha256 = Header(request, "x-amz-content-sha256");
            IfNoneMatch = Header(request, "If-None-Match");
            Authorization = Header(request, "Authorization");
            Body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(status) { Content = new StringContent(""), RequestMessage = request };
        }

        private static string? Header(HttpRequestMessage request, string name) => request.Headers.TryGetValues(name, out var values) ? string.Join(",", values) : null;
    }

    private sealed class StubFactory(HttpMessageHandler handler) : HttpClientFactory
    {
        public override HttpClient CreateHttpClient(IClientConfig clientConfig) => new(handler, disposeHandler: false);
        public override bool UseSDKHttpClientCaching(IClientConfig clientConfig) => false;
        public override bool DisposeHttpClientsAfterUse(IClientConfig clientConfig) => false;
    }

    private static S3BlobProvider Provider(S3Stub stub, bool disablePayloadSigning) => new(
        new AmazonS3Client(new BasicAWSCredentials("test", "test"), new AmazonS3Config
        {
            ServiceURL = "https://store.test",
            AuthenticationRegion = "auto",
            ForcePathStyle = true,
            MaxErrorRetry = 0,
            RequestChecksumCalculation = RequestChecksumCalculation.WHEN_REQUIRED,
            ResponseChecksumValidation = ResponseChecksumValidation.WHEN_REQUIRED,
            HttpClientFactory = new StubFactory(stub),
        }),
        new S3Options { Bucket = "files", DisablePayloadSigning = disablePayloadSigning });

    private static MemoryStream Content() => new(Encoding.UTF8.GetBytes("hello"));

    [Fact]
    public async Task Uploads_use_the_streaming_signature_by_default()
    {
        var stub = new S3Stub(HttpStatusCode.OK);
        await Provider(stub, disablePayloadSigning: false).PutAsync("t1/o1", Content(), "text/plain");
        Assert.StartsWith("STREAMING-", stub.ContentSha256);
    }

    [Fact]
    public async Task Without_payload_signing_the_content_is_sent_plain_and_the_request_stays_signed_and_create_only()
    {
        var stub = new S3Stub(HttpStatusCode.OK);
        await Provider(stub, disablePayloadSigning: true).PutAsync("t1/o1", Content(), "text/plain");
        Assert.Equal("UNSIGNED-PAYLOAD", stub.ContentSha256);
        Assert.Equal("hello", stub.Body);
        Assert.Equal("*", stub.IfNoneMatch);
        Assert.StartsWith("AWS4-HMAC-SHA256", stub.Authorization);
    }

    [Fact]
    public async Task Without_payload_signing_an_existing_object_is_still_not_overwritten()
    {
        var stub = new S3Stub(HttpStatusCode.PreconditionFailed);
        await Assert.ThrowsAsync<BlobAlreadyExistsException>(() => Provider(stub, disablePayloadSigning: true).PutAsync("t1/o1", Content(), null));
    }
}
