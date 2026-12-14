package s3

import "testing"

// oldestVersion never panics, and a listing it accepts names a version.
func FuzzOldestVersion(f *testing.F) {
	f.Add(`<ListVersionsResult><IsTruncated>false</IsTruncated><Version><Key>boots/ab</Key><VersionId>v1</VersionId></Version><Version><Key>boots/ab</Key><VersionId>v0</VersionId></Version></ListVersionsResult>`, "boots/ab")
	f.Add(`<ListVersionsResult><Version><Key>boots/abc</Key><VersionId>x</VersionId></Version></ListVersionsResult>`, "boots/ab")
	f.Add(`<ListVersionsResult><IsTruncated>true</IsTruncated></ListVersionsResult>`, "k")
	f.Fuzz(func(t *testing.T, body, key string) {
		id, err := oldestVersion([]byte(body), key)
		if err != nil {
			return
		}
		if id == "" {
			t.Fatal("no error and no version")
		}
	})
}
