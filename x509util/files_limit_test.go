// Copyright 2026 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package x509util

import (
	"bytes"
	"io"
	"testing"
)

func TestReadLimited(t *testing.T) {
	for _, tc := range []struct {
		size    int64
		wantErr bool
	}{
		{size: 0},
		{size: maxHTTPResponseBytes},
		{size: maxHTTPResponseBytes + 1, wantErr: true},
	} {
		data, err := readLimited(io.LimitReader(zeros{}, tc.size))
		if gotErr := err != nil; gotErr != tc.wantErr {
			t.Errorf("readLimited(%d bytes): err=%v, wantErr=%v", tc.size, err, tc.wantErr)
		}
		if err == nil && int64(len(data)) != tc.size {
			t.Errorf("readLimited(%d bytes) returned %d bytes", tc.size, len(data))
		}
	}
	if _, err := readLimited(bytes.NewReader([]byte("abc"))); err != nil {
		t.Errorf("readLimited(small) = %v", err)
	}
}

// zeros is an endless reader of zero bytes.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
