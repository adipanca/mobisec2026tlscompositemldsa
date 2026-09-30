package OpenSSL::safe::installdata;

use strict;
use warnings;
use Exporter;
our @ISA = qw(Exporter);
our @EXPORT = qw(
    @PREFIX
    @libdir
    @BINDIR @BINDIR_REL_PREFIX
    @LIBDIR @LIBDIR_REL_PREFIX
    @INCLUDEDIR @INCLUDEDIR_REL_PREFIX
    @APPLINKDIR @APPLINKDIR_REL_PREFIX
    @ENGINESDIR @ENGINESDIR_REL_LIBDIR
    @MODULESDIR @MODULESDIR_REL_LIBDIR
    @PKGCONFIGDIR @PKGCONFIGDIR_REL_LIBDIR
    @CMAKECONFIGDIR @CMAKECONFIGDIR_REL_LIBDIR
    $VERSION @LDLIBS
);

our @PREFIX                     = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35' );
our @libdir                     = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/lib' );
our @BINDIR                     = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/bin' );
our @BINDIR_REL_PREFIX          = ( 'bin' );
our @LIBDIR                     = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/lib' );
our @LIBDIR_REL_PREFIX          = ( 'lib' );
our @INCLUDEDIR                 = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/include' );
our @INCLUDEDIR_REL_PREFIX      = ( 'include' );
our @APPLINKDIR                 = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/include/openssl' );
our @APPLINKDIR_REL_PREFIX      = ( 'include/openssl' );
our @ENGINESDIR                 = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/lib/engines-3' );
our @ENGINESDIR_REL_LIBDIR      = ( 'engines-3' );
our @MODULESDIR                 = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/lib/ossl-modules' );
our @MODULESDIR_REL_LIBDIR      = ( 'ossl-modules' );
our @PKGCONFIGDIR               = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/lib/pkgconfig' );
our @PKGCONFIGDIR_REL_LIBDIR    = ( 'pkgconfig' );
our @CMAKECONFIGDIR             = ( '/home/admin-vb/composite-mldsa-tls-analysis/openssl-poc/setup/openssl-3.5.4/../openssl35/lib/cmake/OpenSSL' );
our @CMAKECONFIGDIR_REL_LIBDIR  = ( 'cmake/OpenSSL' );
our $VERSION                    = '3.5.4';
our @LDLIBS                     =
    # Unix and Windows use space separation, VMS uses comma separation
    $^O eq 'VMS'
    ? split(/ *, */, '-ldl -pthread ')
    : split(/ +/, '-ldl -pthread ');

1;
